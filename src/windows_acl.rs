use crate::windows_account::Account;
use std::{
    ffi::{CStr, c_char, c_void},
    io,
    os::windows::io::{AsRawHandle, BorrowedHandle, RawHandle},
    ptr,
};

const SE_FILE_OBJECT: i32 = 1;
const OWNER_SECURITY_INFORMATION: u32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 4;
const SE_DACL_PROTECTED: u16 = 0x1000;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
const SDDL_REVISION_1: u32 = 1;

#[repr(C)]
struct Acl {
    revision: u8,
    reserved: u8,
    size: u16,
    ace_count: u16,
    reserved2: u16,
}

#[repr(C)]
struct AceHeader {
    kind: u8,
    flags: u8,
    size: u16,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn GetSecurityInfo(
        handle: RawHandle,
        kind: i32,
        information: u32,
        owner: *mut *const u8,
        group: *mut *const u8,
        dacl: *mut *const Acl,
        sacl: *mut *const Acl,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn EqualSid(left: *const u8, right: *const u8) -> i32;
    fn GetSecurityDescriptorControl(
        descriptor: *const c_void,
        control: *mut u16,
        revision: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        descriptor: *const c_void,
        present: *mut i32,
        dacl: *mut *const Acl,
        defaulted: *mut i32,
    ) -> i32;
    fn GetAce(acl: *const Acl, index: u32, ace: *mut *const AceHeader) -> i32;
    fn ConvertSidToStringSidA(sid: *const u8, string: *mut *mut c_char) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorA(
        string: *const c_char,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(allocation: *mut c_void) -> *mut c_void;
}

pub(crate) struct Descriptor(*mut c_void);

impl Descriptor {
    /// Builds `O:<sid>D:P(A;;FA;;;<sid>)` to pass in OBJECT_ATTRIBUTES on FILE_CREATE.
    pub(crate) fn private(account: &Account) -> io::Result<Self> {
        let mut text = ptr::null_mut();
        // SAFETY: Account stores the token SID with DWORD alignment and the
        // output slot remains live for the call.
        if unsafe { ConvertSidToStringSidA(account.sid().as_ptr(), &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if text.is_null() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: The converted SID is NUL-terminated ASCII and remains
        // allocated until LocalFree below.
        let sid = unsafe { CStr::from_ptr(text) }.to_bytes();
        let sddl = [b"O:", sid, b"D:P(A;;FA;;;", sid, b")\0"].concat();
        // SAFETY: ConvertSidToStringSidA transferred this allocation to us.
        unsafe { LocalFree(text.cast()) };

        let mut descriptor = ptr::null_mut();
        // SAFETY: The SDDL is NUL-terminated, the output slot remains live
        // and the size output is optional.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorA(
                sddl.as_ptr().cast(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if converted == 0 {
            return Err(io::Error::last_os_error());
        }
        if descriptor.is_null() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self(descriptor))
    }

    pub(crate) fn as_ptr(&self) -> *const c_void {
        self.0
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: The Windows API transferred one LocalFree allocation to us.
        unsafe { LocalFree(self.0) };
    }
}

/// Requires a file or directory handle opened with READ_CONTROL.
pub fn require_private_acl(handle: BorrowedHandle<'_>, account: &Account) -> io::Result<()> {
    let mut owner = ptr::null();
    let mut acl = ptr::null();
    let mut descriptor = ptr::null_mut();
    // SAFETY: The borrowed handle and output slots remain live for the call.
    let status = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if descriptor.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let descriptor = Descriptor(descriptor);
    let sid = account.sid();
    let mut control = 0;
    let mut revision = 0;
    let mut present = 0;
    let mut defaulted = 0;
    // SAFETY: The returned owner and DACL borrow the live descriptor.
    // Account stores the token SID with DWORD alignment.
    unsafe {
        if owner.is_null() || EqualSid(owner, sid.as_ptr()) == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) == 0
            || GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut acl, &mut defaulted) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let expected_size = size_of::<AceHeader>() + size_of::<u32>() + sid.len();
        if control & SE_DACL_PROTECTED == 0
            || present == 0
            || acl.is_null()
            || (*acl).ace_count != 1
            || usize::from((*acl).size) < size_of::<Acl>() + expected_size
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }

        let mut ace = ptr::null();
        if GetAce(acl, 0, &mut ace) == 0 {
            return Err(io::Error::last_os_error());
        }
        // An ACCESS_ALLOWED_ACE contains the header, a DWORD mask and the SID.
        if ace.is_null()
            || (*ace).kind != ACCESS_ALLOWED_ACE_TYPE
            || (*ace).flags != 0
            || usize::from((*ace).size) != expected_size
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mask = ace.add(1).cast::<u32>();
        if mask.read_unaligned() != FILE_ALL_ACCESS
            || std::slice::from_raw_parts(mask.add(1).cast::<u8>(), sid.len()) != sid
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}
