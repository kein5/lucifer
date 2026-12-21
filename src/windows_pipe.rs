//! Private byte-mode pipes for child stdio. The parent requests cancellation
//! at the deadline and waits for completion before releasing the buffer.
//! Completion can race cancellation or take longer than the deadline.
//! A deadline that has already passed prevents submission. After an I/O
//! error, close the pipe and stop the child because a prefix may have moved.

use crate::{
    windows_account::{Account, random_bytes},
    windows_acl::Descriptor,
};
use std::{
    ffi::c_void,
    fs::File,
    io,
    os::windows::io::{
        AsHandle, AsRawHandle, BorrowedHandle, HandleOrInvalid, HandleOrNull, OwnedHandle,
        RawHandle,
    },
    ptr,
    time::{Duration, Instant},
};

mod child;

pub use child::Child;

const PIPE_ACCESS_INBOUND: u32 = 0x1;
const PIPE_ACCESS_OUTBOUND: u32 = 0x2;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
/// PIPE_TYPE_BYTE, PIPE_READMODE_BYTE and PIPE_WAIT are all zero.
const PIPE_BYTE_MODE: u32 = 0;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x8;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const OPEN_EXISTING: u32 = 3;
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
const SECURITY_ANONYMOUS: u32 = 0;
const BUFFER_SIZE: u32 = 64 * 1024;
const ERROR_BROKEN_PIPE: i32 = 109;
const ERROR_OPERATION_ABORTED: i32 = 995;
const ERROR_IO_PENDING: i32 = 997;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 0x102;
const INFINITE: u32 = u32::MAX;
const STATUS_PENDING: u32 = 0x103;
const FILE_TYPE_PIPE: u32 = 3;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *const c_void,
    inherit: i32,
}

/// OVERLAPPED with its offset union spelled as the two DWORDs.
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: RawHandle,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_size: u32,
        in_size: u32,
        default_timeout: u32,
        security: *const SecurityAttributes,
    ) -> HandleOrInvalid;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const SecurityAttributes,
        disposition: u32,
        flags: u32,
        template: RawHandle,
    ) -> HandleOrInvalid;
    fn CreateEventW(
        security: *const SecurityAttributes,
        manual_reset: i32,
        initial: i32,
        name: *const u16,
    ) -> HandleOrNull;
    fn GetNamedPipeClientProcessId(pipe: RawHandle, id: *mut u32) -> i32;
    fn GetNamedPipeServerProcessId(pipe: RawHandle, id: *mut u32) -> i32;
    fn ReadFile(
        file: RawHandle,
        buffer: *mut u8,
        len: u32,
        read: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn WriteFile(
        file: RawHandle,
        buffer: *const u8,
        len: u32,
        written: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn GetOverlappedResult(
        file: RawHandle,
        overlapped: *const Overlapped,
        transferred: *mut u32,
        wait: i32,
    ) -> i32;
    fn CancelIoEx(file: RawHandle, overlapped: *const Overlapped) -> i32;
    fn WaitForSingleObject(handle: RawHandle, millis: u32) -> u32;
    fn GetFileType(file: RawHandle) -> u32;
}

/// A manual-reset event reserved for this pipe's one operation at a time.
struct Event(OwnedHandle);

impl Event {
    fn new() -> io::Result<Self> {
        // SAFETY: Null attributes and name create an unnamed, non-inheritable
        // event. HandleOrNull holds either a fresh owned handle or null.
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        OwnedHandle::try_from(event)
            .map(Self)
            .map_err(|_| io::Error::last_os_error())
    }
}

struct Endpoint {
    pipe: OwnedHandle,
    event: Event,
}

/// The parent's end of the child's stdin.
pub struct ParentWriter(Endpoint);

/// The parent's end of the child's stdout.
pub struct ParentReader(Endpoint);

/// Create the child's stdin. The returned file is synchronous and
/// non-inheritable. Child::spawn enables inheritance only on its own child ends.
pub fn child_stdin(account: &Account) -> io::Result<(ParentWriter, File)> {
    let (endpoint, child) = pair(account, PIPE_ACCESS_OUTBOUND, GENERIC_READ)?;
    Ok((ParentWriter(endpoint), child))
}

/// Create the child's stdout. The returned file is synchronous and
/// non-inheritable. Child::spawn enables inheritance only on its own child ends.
pub fn child_stdout(account: &Account) -> io::Result<(ParentReader, File)> {
    let (endpoint, child) = pair(
        account,
        PIPE_ACCESS_INBOUND,
        GENERIC_WRITE | FILE_READ_ATTRIBUTES,
    )?;
    Ok((ParentReader(endpoint), child))
}

/// Duplicate stdin and stdout for binary I/O when both report FILE_TYPE_PIPE.
/// Dropping the files leaves the original standard handles open.
pub fn agent_stdio() -> io::Result<(File, File)> {
    Ok((
        pipe_file(io::stdin().as_handle(), "stdin")?,
        pipe_file(io::stdout().as_handle(), "stdout")?,
    ))
}

fn pipe_file(handle: BorrowedHandle<'_>, name: &str) -> io::Result<File> {
    let file = File::from(handle.try_clone_to_owned()?);
    // SAFETY: The file owns this live handle.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_PIPE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("agent {name} is not a pipe"),
        ));
    }
    Ok(file)
}

impl ParentWriter {
    /// Return the byte count if the write completes before cancellation wins.
    pub fn write(&mut self, bytes: &[u8], deadline: Instant) -> io::Result<usize> {
        self.0.transfer(Buffer::Write(bytes), deadline)
    }
}

impl ParentReader {
    /// For a nonempty buffer, Ok(0) signals EOF.
    pub fn read(&mut self, bytes: &mut [u8], deadline: Instant) -> io::Result<usize> {
        match self.0.transfer(Buffer::Read(bytes), deadline) {
            Err(error) if error.raw_os_error() == Some(ERROR_BROKEN_PIPE) => Ok(0),
            result => result,
        }
    }
}

fn pair(account: &Account, open_mode: u32, child_access: u32) -> io::Result<(Endpoint, File)> {
    let name = format!(
        r"\\.\pipe\lucifer-{:032x}",
        u128::from_be_bytes(random_bytes()?)
    );
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let descriptor = Descriptor::private(account)?;
    let security = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        descriptor: descriptor.as_ptr(),
        inherit: 0,
    };
    // SAFETY: The name is NUL-terminated and the attributes and descriptor
    // outlive the call. HandleOrInvalid holds a fresh owned handle or the
    // invalid value. The first-instance flag fails if the name is taken.
    let server = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open_mode | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_BYTE_MODE | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            BUFFER_SIZE,
            BUFFER_SIZE,
            0,
            &security,
        )
    };
    let server = OwnedHandle::try_from(server).map_err(|_| io::Error::last_os_error())?;
    // SAFETY: The name is NUL-terminated. Null attributes keep the handle
    // non-inheritable and without FILE_FLAG_OVERLAPPED it is synchronous.
    // Anonymous SQOS denies the server any use of this token.
    let client = unsafe {
        CreateFileW(
            name.as_ptr(),
            child_access,
            0,
            ptr::null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            ptr::null_mut(),
        )
    };
    let client = OwnedHandle::try_from(client).map_err(|_| io::Error::last_os_error())?;
    // Another process may connect between the two calls, and the client
    // may reach a server it did not expect. Both ends must be this process.
    require_own_process(&server, GetNamedPipeClientProcessId)?;
    require_own_process(&client, GetNamedPipeServerProcessId)?;
    let endpoint = Endpoint {
        pipe: server,
        event: Event::new()?,
    };
    Ok((endpoint, File::from(client)))
}

fn require_own_process(
    pipe: &OwnedHandle,
    query: unsafe extern "system" fn(RawHandle, *mut u32) -> i32,
) -> io::Result<()> {
    let mut id = 0;
    // SAFETY: The handle is a live pipe end and the output slot is writable.
    if unsafe { query(pipe.as_raw_handle(), &mut id) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if id != std::process::id() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pipe endpoint belongs to another process",
        ));
    }
    Ok(())
}

enum Buffer<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

enum Wait {
    Ready,
    Expired,
    Failed(io::Error),
}

impl Endpoint {
    fn transfer(&mut self, buffer: Buffer<'_>, deadline: Instant) -> io::Result<usize> {
        let len = match &buffer {
            Buffer::Read(bytes) => bytes.len(),
            Buffer::Write(bytes) => bytes.len(),
        };
        if len == 0 {
            return Ok(0);
        }
        if deadline <= Instant::now() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        let pipe = self.pipe.as_raw_handle();
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event: self.event.0.as_raw_handle(),
        };
        let operation = &raw mut overlapped;
        // SAFETY: The buffer is borrowed for this whole call and the
        // OVERLAPPED is not touched except through this pointer. Every path
        // below either sees the call finish synchronously or drains it.
        let started = unsafe {
            match buffer {
                Buffer::Read(bytes) => {
                    ReadFile(pipe, bytes.as_mut_ptr(), len, ptr::null_mut(), operation)
                }
                Buffer::Write(bytes) => {
                    WriteFile(pipe, bytes.as_ptr(), len, ptr::null_mut(), operation)
                }
            }
        };
        if started != 0 {
            return drain(pipe, operation);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_IO_PENDING) {
            return Err(error);
        }
        let mut pending = Pending {
            pipe,
            operation,
            live: true,
        };
        let wait = wait(&self.event, deadline);
        let result = pending.finish(!matches!(wait, Wait::Ready));
        match wait {
            Wait::Ready => result,
            Wait::Expired => match result {
                Err(error) if error.raw_os_error() == Some(ERROR_OPERATION_ABORTED) => {
                    Err(io::ErrorKind::TimedOut.into())
                }
                result => result,
            },
            Wait::Failed(error) => Err(error),
        }
    }
}

fn wait(event: &Event, deadline: Instant) -> Wait {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Wait::Expired;
        }
        let millis = u32::try_from(remaining.as_nanos().div_ceil(1_000_000))
            .unwrap_or(INFINITE)
            .min(INFINITE - 1);
        // SAFETY: The event handle is owned by the endpoint and stays live.
        match unsafe { WaitForSingleObject(event.0.as_raw_handle(), millis) } {
            WAIT_OBJECT_0 => return Wait::Ready,
            WAIT_TIMEOUT => {}
            _ => return Wait::Failed(io::Error::last_os_error()),
        }
    }
}

/// A started operation. Dropping it, even while unwinding, cancels and
/// drains it so the kernel never writes to a released buffer.
struct Pending {
    pipe: RawHandle,
    operation: *mut Overlapped,
    live: bool,
}

impl Pending {
    fn finish(&mut self, cancel: bool) -> io::Result<usize> {
        if cancel {
            // SAFETY: The pipe and OVERLAPPED are live. ERROR_NOT_FOUND only
            // means the operation already completed.
            unsafe { CancelIoEx(self.pipe, self.operation) };
        }
        let result = drain(self.pipe, self.operation);
        self.live = false;
        result
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.live {
            let _ = self.finish(true);
        }
    }
}

fn drain(pipe: RawHandle, operation: *mut Overlapped) -> io::Result<usize> {
    loop {
        let mut transferred = 0;
        // SAFETY: The OVERLAPPED stays live until this loop observes its
        // completion. Waiting uses its manual-reset event.
        if unsafe { GetOverlappedResult(pipe, operation, &mut transferred, 1) } != 0 {
            return Ok(transferred as usize);
        }
        let error = io::Error::last_os_error();
        // SAFETY: This is HasOverlappedIoCompleted. The kernel stores the
        // final status before it signals, so the read sees completion.
        let status = unsafe { (&raw const (*operation).internal).read_volatile() };
        if status as u32 != STATUS_PENDING {
            return Err(error);
        }
        // Only the wait failed. The operation is still live, so poll it.
        std::thread::sleep(Duration::from_millis(1));
    }
}
