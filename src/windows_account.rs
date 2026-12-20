use crate::account_format::PushPrincipals;
use std::{
    ffi::OsString,
    io,
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    },
    path::{Path, PathBuf},
    ptr,
};

const TOKEN_QUERY: u32 = 8;
const ERROR_NO_TOKEN: i32 = 1008;
const TOKEN_USER: i32 = 1;
const SECURITY_MAX_SID_SIZE: usize = 68;

#[repr(C)]
struct TokenUser {
    sid: *const u8,
    attributes: u32,
}

#[repr(C, align(4))]
struct Sid([u8; SECURITY_MAX_SID_SIZE]);

#[repr(C)]
struct TokenUserBuffer {
    user: TokenUser,
    storage: Sid,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> RawHandle;
    fn GetCurrentThread() -> RawHandle;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenThreadToken(thread: RawHandle, access: u32, as_self: i32, token: *mut RawHandle) -> i32;
    fn OpenProcessToken(process: RawHandle, access: u32, token: *mut RawHandle) -> i32;
    fn GetTokenInformation(
        token: RawHandle,
        class: i32,
        output: *mut TokenUserBuffer,
        size: u32,
        written: *mut u32,
    ) -> i32;
    fn GetLengthSid(sid: *const u8) -> u32;
}

#[link(name = "userenv")]
unsafe extern "system" {
    fn GetUserProfileDirectoryW(token: RawHandle, path: *mut u16, size: *mut u32) -> i32;
}

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(algorithm: RawHandle, buffer: *mut u8, size: u32, flags: u32) -> i32;
}

/// Generate a pair for first-time setup. Reuse the stored pair on subsequent transfers.
pub fn generate_push_principals() -> io::Result<PushPrincipals> {
    PushPrincipals::decode(&random_bytes::<32>()?)
}

pub(crate) fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 2;
    let mut raw = [0u8; N];
    // SAFETY: The system RNG takes a null algorithm handle and writes into the live buffer.
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            raw.as_mut_ptr(),
            raw.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(io::Error::other(format!(
            "BCryptGenRandom failed with NTSTATUS {status:#010x}"
        )));
    }
    Ok(raw)
}

pub struct Account {
    sid: Sid,
    sid_len: usize,
    profile: PathBuf,
}

impl Account {
    pub fn current() -> io::Result<Self> {
        let token = primary_token()?;
        let mut info = TokenUserBuffer {
            user: TokenUser {
                sid: ptr::null(),
                attributes: 0,
            },
            storage: Sid([0; SECURITY_MAX_SID_SIZE]),
        };
        let mut written = 0;
        // SAFETY: The TOKEN_USER header and trailing SID fit in this aligned buffer.
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TOKEN_USER,
                &mut info,
                size_of::<TokenUserBuffer>() as u32,
                &mut written,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let start = info
            .user
            .sid
            .addr()
            .wrapping_sub(ptr::addr_of!(info).addr());
        let written = written as usize;
        if written > size_of::<TokenUserBuffer>()
            || start < size_of::<TokenUser>()
            || start > written.saturating_sub(8)
            || !start.is_multiple_of(4)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: TokenUser returned a valid SID. Its fixed header lies in
        // the buffer and GetLengthSid reads the subauthority count.
        let len = unsafe { GetLengthSid(info.user.sid) } as usize;
        if !(8..=SECURITY_MAX_SID_SIZE).contains(&len) || len > written - start {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: The entire SID lies within the live query buffer.
        let bytes = unsafe { std::slice::from_raw_parts(info.user.sid, len) };
        let mut sid = Sid([0; SECURITY_MAX_SID_SIZE]);
        sid.0[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            sid,
            sid_len: bytes.len(),
            profile: profile_path(&token)?,
        })
    }

    pub fn sid(&self) -> &[u8] {
        &self.sid.0[..self.sid_len]
    }

    /// The profile spelling still needs volume, handle and ownership checks.
    pub fn profile(&self) -> &Path {
        &self.profile
    }
}

fn primary_token() -> io::Result<OwnedHandle> {
    let mut token = ptr::null_mut();
    // SAFETY: Both current-object handles are borrowed. Each successful
    // open writes a fresh token handle, taken into ownership exactly once.
    unsafe {
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) != 0 {
            drop(OwnedHandle::from_raw_handle(token));
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_NO_TOKEN) {
            return Err(error);
        }
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(token))
    }
}

fn profile_path(token: &OwnedHandle) -> io::Result<PathBuf> {
    let mut path = vec![0u16; 32768];
    let mut size = path.len() as u32;
    // SAFETY: size counts writable UTF-16 units, including the terminator.
    if unsafe { GetUserProfileDirectoryW(token.as_raw_handle(), path.as_mut_ptr(), &mut size) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let end = path
        .iter()
        .position(|&c| c == 0)
        .ok_or(io::ErrorKind::InvalidData)?;
    let path = PathBuf::from(OsString::from_wide(&path[..end]));
    if !path.is_absolute() || !crate::windows_path::local(path.as_os_str()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::Account;
    use std::io::ErrorKind;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ImpersonateSelf(level: i32) -> i32;
        fn RevertToSelf() -> i32;
    }

    #[test]
    fn refuse_even_the_same_user_while_impersonating() {
        const SECURITY_IMPERSONATION: i32 = 2;
        Account::current().unwrap();
        struct Revert;
        impl Drop for Revert {
            fn drop(&mut self) {
                // SAFETY: The guard stays on the impersonating test thread.
                assert_ne!(unsafe { RevertToSelf() }, 0);
            }
        }
        // SAFETY: ImpersonateSelf affects only the calling thread.
        assert_ne!(unsafe { ImpersonateSelf(SECURITY_IMPERSONATION) }, 0);
        let guard = Revert;
        let result = Account::current();
        drop(guard);
        assert_eq!(result.err().unwrap().kind(), ErrorKind::PermissionDenied);
        Account::current().unwrap();
    }
}
