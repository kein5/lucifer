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
/// Object, container, no-propagate, inherit-only and inherited.
const ACE_INHERITANCE_FLAGS: u8 = 0x1f;
const INHERIT_ONLY_ACE: u8 = 0x08;
const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
const FILE_GENERIC_READ_EXECUTE: u32 = 0x0012_00a9;
/// FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY creates entries without replacing existing ones.
const FILE_ADD_ENTRIES: u32 = 0x0000_0006;
const SDDL_REVISION_1: u32 = 1;
const WIN_LOCAL_SYSTEM_SID: i32 = 22;
const WIN_BUILTIN_ADMINISTRATORS_SID: i32 = 26;

#[repr(C)]
struct ServiceSid {
    revision: u8,
    count: u8,
    authority: [u8; 6],
    subauthorities: [u32; 6],
}

static TRUSTED_INSTALLER: ServiceSid = ServiceSid {
    revision: 1,
    count: 6,
    authority: [0, 0, 0, 0, 0, 5],
    subauthorities: [
        80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464,
    ],
};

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
    fn IsWellKnownSid(sid: *const u8, kind: i32) -> i32;
    fn EqualSid(left: *const u8, right: *const u8) -> i32;
    fn GetSecurityDescriptorOwner(
        descriptor: *const c_void,
        owner: *mut *const u8,
        defaulted: *mut i32,
    ) -> i32;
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
    pub(crate) fn private(account: &Account) -> io::Result<Self> {
        Self::for_account("O:USERD:P(A;;FA;;;USER)", account)
    }

    fn for_account(template: &str, account: &Account) -> io::Result<Self> {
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
        let sddl = unsafe { CStr::from_ptr(text) }
            .to_str()
            .map(|sid| template.replace("USER", sid));
        // SAFETY: ConvertSidToStringSidA transferred this allocation to us.
        unsafe { LocalFree(text.cast()) };
        let sddl = std::ffi::CString::new(sddl.map_err(|_| io::ErrorKind::InvalidData)?)?;
        Self::from_sddl(&sddl)
    }

    fn from_sddl(sddl: &CStr) -> io::Result<Self> {
        let mut descriptor = ptr::null_mut();
        // SAFETY: The SDDL is NUL-terminated, the output slot remains live
        // and the size output is optional.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorA(
                sddl.as_ptr(),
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
    require_acl(handle, account, Policy::Private)
}

/// Check a stable directory from the volume root through the profile.
/// TrustedInstaller qualifies only as an owner. Only LocalSystem and
/// Administrators can receive extra control on OS-owned ancestors.
pub fn require_ancestor_acl(handle: BorrowedHandle<'_>, account: &Account) -> io::Result<()> {
    require_acl(handle, account, Policy::Ancestor)
}

enum Policy {
    Private,
    Ancestor,
}

fn require_acl(handle: BorrowedHandle<'_>, account: &Account, policy: Policy) -> io::Result<()> {
    let mut descriptor = ptr::null_mut();
    // SAFETY: The borrowed handle and output slots remain live for the call.
    let status = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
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
    check_descriptor(&Descriptor(descriptor), account, policy)
}

fn check_descriptor(descriptor: &Descriptor, account: &Account, policy: Policy) -> io::Result<()> {
    let mut owner = ptr::null();
    let mut acl = ptr::null();
    let sid = account.sid();
    let mut control = 0;
    let mut revision = 0;
    let mut present = 0;
    let mut defaulted = 0;
    // SAFETY: The returned owner and DACL borrow the live descriptor.
    // The token SID and the fixed six-subauthority service SID are DWORD-aligned.
    unsafe {
        if GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut defaulted) == 0 {
            return Err(io::Error::last_os_error());
        }
        if owner.is_null() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let os_identity = |value| {
            IsWellKnownSid(value, WIN_LOCAL_SYSTEM_SID) != 0
                || IsWellKnownSid(value, WIN_BUILTIN_ADMINISTRATORS_SID) != 0
        };
        let os_owned = matches!(policy, Policy::Ancestor)
            && (os_identity(owner) || EqualSid(owner, (&raw const TRUSTED_INSTALLER).cast()) != 0);
        if !os_owned && EqualSid(owner, sid.as_ptr()) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted owner",
            ));
        }
        if GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) == 0
            || GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut acl, &mut defaulted) == 0
        {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || acl.is_null() || usize::from((*acl).size) < size_of::<Acl>() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if matches!(policy, Policy::Private)
            && (control & SE_DACL_PROTECTED == 0 || (*acl).ace_count != 1)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }

        let end = acl.addr() + usize::from((*acl).size);
        for index in 0..u32::from((*acl).ace_count) {
            let mut ace = ptr::null();
            if GetAce(acl, index, &mut ace) == 0 {
                return Err(io::Error::last_os_error());
            }
            let available = end.saturating_sub(ace.addr());
            if ace.addr() < acl.addr() + size_of::<Acl>()
                || !ace.is_aligned()
                || available < size_of::<AceHeader>()
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let size = usize::from((*ace).size);
            let prefix = size_of::<AceHeader>() + size_of::<u32>();
            if (*ace).kind != ACCESS_ALLOWED_ACE_TYPE || size > available || size < prefix + 8 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let mask = ace.add(1).cast::<u32>();
            let trustee = std::slice::from_raw_parts(mask.add(1).cast::<u8>(), size - prefix);
            if !trustee.as_ptr().cast::<u32>().is_aligned()
                || trustee[0] != 1
                || trustee[1] > 15
                || trustee.len() != 8 + 4 * usize::from(trustee[1])
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let rights = mask.read_unaligned();
            let allowed = match policy {
                Policy::Private => (*ace).flags == 0 && rights == FILE_ALL_ACCESS && trustee == sid,
                Policy::Ancestor => {
                    let flags = (*ace).flags;
                    flags & !ACE_INHERITANCE_FLAGS == 0
                        && (flags & INHERIT_ONLY_ACE != 0
                            || rights & !(FILE_GENERIC_READ_EXECUTE | FILE_ADD_ENTRIES) == 0
                            || trustee == sid
                            || (os_owned && os_identity(trustee.as_ptr())))
                }
            };
            if !allowed {
                let trustee_role =
                    if EqualSid(trustee.as_ptr(), (&raw const TRUSTED_INSTALLER).cast()) != 0 {
                        "TrustedInstaller"
                    } else if os_identity(trustee.as_ptr()) {
                        "LocalSystem or Administrators"
                    } else {
                        "other"
                    };
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "rejected ACE {index}, trustee {trustee_role}, mask {rights:#x}, flags {:#x}",
                        (*ace).flags
                    ),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    fn descriptor(sddl: &str, account: &Account) -> Descriptor {
        Descriptor::for_account(&sddl.replace("INSTALLER", INSTALLER), account).unwrap()
    }

    #[test]
    fn trusted_installer_sid_matches_windows_service_account() {
        let output = std::process::Command::new("pwsh.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                r"[System.Security.Principal.NTAccount]::new('NT SERVICE\TrustedInstaller').Translate([System.Security.Principal.SecurityIdentifier]).Value",
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            std::str::from_utf8(&output.stdout).unwrap().trim(),
            INSTALLER
        );
    }

    #[test]
    fn observed_root_and_profile_acls_pass_as_ancestors_only() {
        let account = Account::current().unwrap();
        for sddl in [
            "O:INSTALLERD:P(A;;FR;;;BU)",
            "O:INSTALLERD:PAI(A;;LC;;;AU)(A;OICIIO;SDGXGWGR;;;AU)(A;OICI;FA;;;SY)\
             (A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;;0x1000a1;;;S-1-15-3-1)",
            "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;USER)\
             (A;;0x100020;;;S-1-15-3-1)(A;;0x100020;;;S-1-15-3-2)",
        ] {
            let descriptor = descriptor(sddl, &account);
            check_descriptor(&descriptor, &account, Policy::Ancestor).unwrap();
            assert_eq!(
                check_descriptor(&descriptor, &account, Policy::Private)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn trusted_installer_ownership_does_not_expand_trustees() {
        let account = Account::current().unwrap();
        for sddl in [
            "O:INSTALLERD:P(A;;0x40;;;BU)",
            "O:INSTALLERD:P(A;;WD;;;AU)",
            "O:INSTALLERD:P(A;;WO;;;BU)",
            "O:INSTALLERD:P(A;;FA;;;INSTALLER)",
            "O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478465D:P(A;;FR;;;BU)",
            "O:USERD:P(A;;FA;;;BA)",
        ] {
            assert_eq!(
                check_descriptor(&descriptor(sddl, &account), &account, Policy::Ancestor)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied,
                "{sddl}"
            );
        }
    }

    #[test]
    fn private_acl_requires_account_ownership_even_with_a_private_dacl() {
        let account = Account::current().unwrap();
        for sddl in [
            "O:INSTALLERD:P(A;;FA;;;USER)",
            "O:SYD:P(A;;FA;;;USER)",
            "O:USERD:P(A;;FA;;;USER)(A;;FA;;;BA)",
        ] {
            assert_eq!(
                check_descriptor(&descriptor(sddl, &account), &account, Policy::Private)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied,
                "{sddl}"
            );
        }
        check_descriptor(
            &descriptor("O:USERD:P(A;;FA;;;USER)", &account),
            &account,
            Policy::Private,
        )
        .unwrap();
    }

    #[test]
    fn os_control_is_limited_to_os_owned_ancestors() {
        let account = Account::current().unwrap();
        for sddl in [c"O:SYD:P(A;;FA;;;BA)", c"O:BAD:P(A;;FA;;;SY)"] {
            let descriptor = Descriptor::from_sddl(sddl).unwrap();
            check_descriptor(&descriptor, &account, Policy::Ancestor).unwrap();
            assert_eq!(
                check_descriptor(&descriptor, &account, Policy::Private)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        for sddl in [c"O:SYD:P(A;;WD;;;BU)", c"O:BUD:P(A;;FR;;;BU)"] {
            let descriptor = Descriptor::from_sddl(sddl).unwrap();
            assert_eq!(
                check_descriptor(&descriptor, &account, Policy::Ancestor)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }
}
