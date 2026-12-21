//! A child process that inherits only its stdio pipes and a NUL stderr. It
//! joins a kill-on-close job at creation, so dropping the Child, or a parent
//! crash, kills it and every process it started.

use super::{
    INFINITE, ParentReader, ParentWriter, SecurityAttributes, WAIT_OBJECT_0, WAIT_TIMEOUT, Wait,
    WaitForSingleObject, child_stdin, child_stdout,
};
use crate::windows_account::Account;
use std::{
    ffi::c_void,
    fs::OpenOptions,
    io,
    marker::PhantomData,
    os::windows::{
        ffi::OsStrExt,
        io::{
            AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, HandleOrNull, OwnedHandle,
            RawHandle,
        },
    },
    path::Path,
    ptr,
    time::Instant,
};

const HANDLE_FLAG_INHERIT: u32 = 1;
const STARTF_USESTDHANDLES: u32 = 0x100;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const PROC_THREAD_ATTRIBUTE_JOB_LIST: usize = 0x0002_000D;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;

/// STARTUPINFOEXW with the three standard handles grouped in stdio.
#[repr(C)]
struct StartupInfoEx {
    size: u32,
    strings: [*mut u16; 3],
    window: [u32; 7],
    flags: u32,
    show_window: u16,
    reserved_len: u16,
    reserved: *mut u8,
    stdio: [RawHandle; 3],
    attributes: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    process: RawHandle,
    thread: RawHandle,
    process_id: u32,
    thread_id: u32,
}

/// JOBOBJECT_EXTENDED_LIMIT_INFORMATION with IO_COUNTERS as six u64s.
#[repr(C)]
#[derive(Default)]
struct ExtendedLimit {
    per_process_user_time: i64,
    per_job_user_time: i64,
    flags: u32,
    minimum_working_set: usize,
    maximum_working_set: usize,
    active_processes: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
    io_counters: [u64; 6],
    process_memory: usize,
    job_memory: usize,
    peak_process_memory: usize,
    peak_job_memory: usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetHandleInformation(handle: RawHandle, mask: u32, flags: u32) -> i32;
    fn CreateJobObjectW(security: *const SecurityAttributes, name: *const u16) -> HandleOrNull;
    fn SetInformationJobObject(job: RawHandle, class: i32, info: *const c_void, len: u32) -> i32;
    fn TerminateJobObject(job: RawHandle, exit_code: u32) -> i32;
    fn InitializeProcThreadAttributeList(
        list: *mut c_void,
        count: u32,
        flags: u32,
        size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        list: *mut c_void,
        flags: u32,
        attribute: usize,
        value: *const c_void,
        size: usize,
        previous: *mut c_void,
        returned: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_security: *const SecurityAttributes,
        thread_security: *const SecurityAttributes,
        inherit: i32,
        flags: u32,
        environment: *const c_void,
        directory: *const u16,
        startup: *const StartupInfoEx,
        info: *mut ProcessInformation,
    ) -> i32;
    fn GetExitCodeProcess(process: RawHandle, code: *mut u32) -> i32;
}

/// Fields drop in order, so the pipes close before the job kills the child.
pub struct Child {
    /// Set to None to close the child's stdin.
    pub stdin: Option<ParentWriter>,
    pub stdout: ParentReader,
    process: OwnedHandle,
    job: OwnedHandle,
}

impl Child {
    /// Start a trusted absolute .exe without a shell or a search path. The
    /// arguments must be nonempty, contain no controls or double quotes,
    /// and have no trailing backslash. Until spawn returns,
    /// a concurrent CreateProcess without a handle list, such as
    /// std::process::Command, can also inherit the child's pipe ends.
    pub fn spawn(account: &Account, program: &Path, args: &[&str]) -> io::Result<Self> {
        let (program, mut command_line) = command_line(program, args)?;
        let (writer, child_in) = child_stdin(account)?;
        let (reader, child_out) = child_stdout(account)?;
        let child_err = OpenOptions::new().write(true).open(r"\\.\NUL")?;
        let job = kill_on_close_job()?;
        let stdio = [&child_in, &child_out, &child_err].map(AsRawHandle::as_raw_handle);
        for handle in stdio {
            // SAFETY: Each file owns its handle until this function returns.
            if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
                == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let jobs = [job.as_raw_handle()];
        let mut attributes = AttributeList::new(2)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &stdio)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
        let startup = StartupInfoEx {
            size: size_of::<StartupInfoEx>() as u32,
            strings: [ptr::null_mut(); 3],
            window: [0; 7],
            flags: STARTF_USESTDHANDLES,
            show_window: 0,
            reserved_len: 0,
            reserved: ptr::null_mut(),
            stdio,
            attributes: attributes.as_mut_ptr(),
        };
        let mut info = ProcessInformation {
            process: ptr::null_mut(),
            thread: ptr::null_mut(),
            process_id: 0,
            thread_id: 0,
        };
        // SAFETY: Both strings are NUL-terminated and the command line is a
        // writable buffer. The attribute list and every handle it names stay
        // live for the call. Null environment and directory inherit ours.
        let created = unsafe {
            CreateProcessW(
                program.as_ptr(),
                command_line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                ptr::null(),
                ptr::null(),
                &startup,
                &mut info,
            )
        };
        if created == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateProcessW transferred both handles to us. The thread
        // handle is not needed.
        let process = unsafe {
            drop(OwnedHandle::from_raw_handle(info.thread));
            OwnedHandle::from_raw_handle(info.process)
        };
        Ok(Self {
            stdin: Some(writer),
            stdout: reader,
            process,
            job,
        })
    }

    /// Poll once even if the deadline has passed. Return the exit code if
    /// available. On timeout, close the pipes, terminate the job and wait
    /// for the child to exit. This final wait has no deadline.
    pub fn wait(self, deadline: Instant) -> io::Result<u32> {
        let error = match wait(&self.process, deadline) {
            Wait::Ready => {
                let mut code = 0;
                // SAFETY: The process handle is live and the output slot is writable.
                if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                return Ok(code);
            }
            Wait::Expired => io::ErrorKind::TimedOut.into(),
            Wait::Failed(error) => error,
        };
        self.terminate()?;
        Err(error)
    }

    /// Close the pipes after an I/O error, terminate the job and wait
    /// for the direct child to exit without a deadline.
    pub fn terminate(self) -> io::Result<()> {
        drop((self.stdin, self.stdout));
        // SAFETY: The job handle is live and owned by this child.
        if unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: The process handle is live.
        if unsafe { WaitForSingleObject(self.process.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl AsHandle for Child {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.process.as_handle()
    }
}

fn command_line(program: &Path, args: &[&str]) -> io::Result<(Vec<u16>, Vec<u16>)> {
    let exe = program
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"));
    let plain = |arg: &&str| {
        !arg.is_empty()
            && !arg.ends_with('\\')
            && !arg.contains(|c: char| c == '"' || c.is_control())
    };
    let mut path: Vec<u16> = program.as_os_str().encode_wide().collect();
    if !program.is_absolute()
        || !exe
        || path.contains(&0)
        || path.contains(&u16::from(b'"'))
        || !args.iter().all(plain)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut line = vec![u16::from(b'"')];
    line.extend(&path);
    line.push(u16::from(b'"'));
    for arg in args {
        line.push(u16::from(b' '));
        line.push(u16::from(b'"'));
        line.extend(arg.encode_utf16());
        line.push(u16::from(b'"'));
    }
    line.push(0);
    path.push(0);
    Ok((path, line))
}

fn kill_on_close_job() -> io::Result<OwnedHandle> {
    // SAFETY: Null attributes and name create an unnamed, non-inheritable job.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    let job = OwnedHandle::try_from(job).map_err(|_| io::Error::last_os_error())?;
    let limit = ExtendedLimit {
        flags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        ..ExtendedLimit::default()
    };
    // SAFETY: The job is live and the limit has the extended class layout.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            (&raw const limit).cast(),
            size_of::<ExtendedLimit>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

/// Unlike the pipe wait, poll once past the deadline so a child that has
/// already exited reports its code instead of being killed.
fn wait(process: &OwnedHandle, deadline: Instant) -> Wait {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let millis = u32::try_from(remaining.as_nanos().div_ceil(1_000_000))
            .unwrap_or(INFINITE)
            .min(INFINITE - 1);
        // SAFETY: The process handle is owned by the child and stays live.
        match unsafe { WaitForSingleObject(process.as_raw_handle(), millis) } {
            WAIT_OBJECT_0 => return Wait::Ready,
            WAIT_TIMEOUT if remaining.is_zero() => return Wait::Expired,
            WAIT_TIMEOUT => {}
            _ => return Wait::Failed(io::Error::last_os_error()),
        }
    }
}

/// The list stores pointers to its values, so it borrows them until it is
/// deleted.
struct AttributeList<'a> {
    buffer: Vec<usize>,
    values: PhantomData<&'a [RawHandle]>,
}

impl<'a> AttributeList<'a> {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: A null list only reports the size it needs.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0; size.div_ceil(size_of::<usize>())];
        // SAFETY: The buffer is pointer-aligned and holds at least size bytes.
        if unsafe {
            InitializeProcThreadAttributeList(buffer.as_mut_ptr().cast(), count, 0, &mut size)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            buffer,
            values: PhantomData,
        })
    }

    fn set(&mut self, attribute: usize, handles: &'a [RawHandle]) -> io::Result<()> {
        // SAFETY: The list is initialized and the handles stay borrowed
        // until it is deleted.
        let updated = unsafe {
            UpdateProcThreadAttribute(
                self.as_mut_ptr(),
                0,
                attribute,
                handles.as_ptr().cast(),
                size_of_val(handles),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if updated == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.buffer.as_mut_ptr().cast()
    }
}

impl Drop for AttributeList<'_> {
    fn drop(&mut self) {
        // SAFETY: The list was initialized and is deleted once.
        unsafe { DeleteProcThreadAttributeList(self.as_mut_ptr()) };
    }
}
