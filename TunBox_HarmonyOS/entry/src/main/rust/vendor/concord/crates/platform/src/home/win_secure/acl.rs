use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_NO_SECURITY_ON_OBJECT, ERROR_NOT_SUPPORTED, ERROR_SUCCESS,
    GENERIC_ALL, GENERIC_WRITE, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACL, CheckTokenMembership,
    CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetAce, GetTokenInformation, INHERIT_ONLY_ACE,
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
    TOKEN_ELEVATION, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenOwner, TokenUser,
    WinBuiltinAdministratorsSid, WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, ACCESS_DENIED_CALLBACK_ACE_TYPE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::super::win_policy::{AceKind, DirAce};

struct LocalMem(*mut c_void);

impl Drop for LocalMem {
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by a Win32 API that documents `LocalFree`, or is null.
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// Admits only the system, administrators and the given users, for a file to be created with: a
/// file created without one takes whatever its directory grants.
pub(super) struct PrivateDescriptor(LocalMem);

impl PrivateDescriptor {
    pub(super) fn new<'a>(users: impl IntoIterator<Item = &'a str>) -> io::Result<Self> {
        let mut sddl = String::from("D:P(A;;FA;;;SY)(A;;FA;;;BA)");
        for sid in users {
            sddl.extend(["(A;;FA;;;", sid, ")"]);
        }
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `wide` is NUL-terminated; the returned descriptor is freed by `LocalMem`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(LocalMem(descriptor)))
    }

    pub(super) fn as_ptr(&self) -> *const c_void {
        self.0.0
    }
}

fn open_current_process_token() -> io::Result<OwnedHandle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle that does not need closing; on success
    // `token` is a fresh handle owned by `OwnedHandle`.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `token` came from a successful `OpenProcessToken` call.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// Converts a Win32 `PSID` into its SDDL string form.
///
/// # Safety
/// `sid` must point to a valid, initialized Windows `SID` for the duration of this call.
unsafe fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut wide: *mut u16 = null_mut();
    // SAFETY: caller guarantees `sid` is a valid Windows SID; `wide` is freed via `LocalMem`.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut wide) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = LocalMem(wide.cast());
    // SAFETY: `ConvertSidToStringSidW` writes a NUL-terminated UTF-16 string into `wide`.
    let slice = unsafe {
        let mut len = 0usize;
        while *wide.add(len) != 0 {
            len += 1;
        }
        std::slice::from_raw_parts(wide, len)
    };
    Ok(String::from_utf16_lossy(slice))
}

pub(super) struct ProcessIdentity {
    pub user_sid: String,
    pub default_owner_sid: String,
    pub is_service: bool,
    pub token_elevated: bool,
}

fn query_token_owner(token: &OwnedHandle) -> io::Result<String> {
    let mut len = 0u32;
    // SAFETY: size-probe call with null output buffer on a live token handle.
    unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenOwner, null_mut(), 0, &mut len);
    }
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(size_of::<u64>())];
    // SAFETY: `buf` is 8-byte aligned and holds at least `len` bytes for `TOKEN_OWNER`.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenOwner,
            buf.as_mut_ptr().cast(),
            len,
            &mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetTokenInformation(TokenOwner)` initialized a `TOKEN_OWNER` prefix inside `buf`.
    let sid = unsafe { (*(buf.as_ptr().cast::<TOKEN_OWNER>())).Owner };
    // SAFETY: `sid` points to a valid Windows SID inside `buf`.
    unsafe { sid_to_string(sid) }
}

fn is_active_admin_member() -> io::Result<bool> {
    let mut sid_buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sid_len = sid_buf.len() as u32;
    // SAFETY: `sid_buf` holds `SECURITY_MAX_SID_SIZE` bytes for `WinBuiltinAdministratorsSid`.
    let created = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            sid_buf.as_mut_ptr().cast(),
            &mut sid_len,
        )
    };
    if created == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut is_member = 0;
    // SAFETY: null token checks the process effective token against the initialized admin SID.
    let ok =
        unsafe { CheckTokenMembership(null_mut(), sid_buf.as_mut_ptr().cast(), &mut is_member) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(is_member != 0)
}

pub(super) fn query_process_identity() -> io::Result<ProcessIdentity> {
    let token = open_current_process_token()?;
    let mut len = 0u32;
    // SAFETY: size-probe call with null output buffer on a live token handle.
    unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut len);
    }
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(size_of::<u64>())];
    // SAFETY: `buf` is 8-byte aligned and holds at least `len` bytes for `TOKEN_USER`.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            len,
            &mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetTokenInformation(TokenUser)` initialized a `TOKEN_USER` prefix inside `buf`.
    let sid = unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    // SAFETY: `sid` points to a valid Windows SID inside `buf`.
    let user_sid = unsafe { sid_to_string(sid) }?;
    // SAFETY: `sid` points into `buf`, which stays live through the `IsWellKnownSid` calls.
    let is_service = unsafe {
        IsWellKnownSid(sid, WinLocalSystemSid) != 0
            || IsWellKnownSid(sid, WinLocalServiceSid) != 0
            || IsWellKnownSid(sid, WinNetworkServiceSid) != 0
    };
    let default_owner_sid = query_token_owner(&token).unwrap_or_else(|_| user_sid.clone());

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut elev_len = 0u32;
    // SAFETY: `elevation` is a writable `TOKEN_ELEVATION` matching the passed byte length.
    let elev_ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut elev_len,
        )
    };
    let token_elevated =
        (elev_ok != 0 && elevation.TokenIsElevated != 0) || is_active_admin_member()?;
    Ok(ProcessIdentity {
        user_sid,
        default_owner_sid,
        is_service,
        token_elevated,
    })
}

pub(super) fn handle_owner_sid(handle: &OwnedHandle) -> io::Result<Option<String>> {
    let mut owner: PSID = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `handle` is open; `owner` borrows from `descriptor`, which `_guard` frees.
    let status = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    let _guard = LocalMem(descriptor);
    match status {
        ERROR_SUCCESS => {}
        ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_NO_SECURITY_ON_OBJECT => {
            return Ok(None);
        }
        _ => return Err(io::Error::from_raw_os_error(status as i32)),
    }
    if owner.is_null() {
        Ok(None)
    } else {
        // SAFETY: `owner` is a non-null SID inside `descriptor`, kept live by `_guard`.
        Ok(Some(unsafe { sid_to_string(owner) }?))
    }
}

pub(super) fn handle_security(
    handle: &OwnedHandle,
) -> io::Result<(Option<String>, Option<Vec<DirAce>>)> {
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `handle` is open; `owner` and `dacl` borrow from `descriptor`, freed by `_guard`.
    let status = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    let _guard = LocalMem(descriptor);
    match status {
        ERROR_SUCCESS => {}
        ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_NO_SECURITY_ON_OBJECT => {
            return Ok((None, None));
        }
        _ => return Err(io::Error::from_raw_os_error(status as i32)),
    }
    let owner_sid = if owner.is_null() {
        None
    } else {
        // SAFETY: `owner` is a non-null SID inside `descriptor`, kept live by `_guard`.
        Some(unsafe { sid_to_string(owner) }?)
    };
    if dacl.is_null() {
        return Ok((owner_sid, None));
    }
    let mut aces = Vec::new();
    // SAFETY: `dacl` is a valid ACL inside `descriptor` for the lifetime of `_guard`.
    let count = unsafe { u32::from((*dacl).AceCount) };
    let dir_write_pair = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;
    let generic_write = GENERIC_ALL | GENERIC_WRITE;
    for index in 0..count {
        let mut raw_ace: *mut c_void = null_mut();
        // SAFETY: `index < (*dacl).AceCount` on a live ACL.
        if unsafe { GetAce(dacl, index, &mut raw_ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `GetAce` returns a pointer to an `ACE_HEADER` within `dacl`.
        let header = unsafe { &*(raw_ace.cast::<ACE_HEADER>()) };
        if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        let ace_type = u32::from(header.AceType);
        if ace_type == ACCESS_ALLOWED_ACE_TYPE {
            // SAFETY: `ACCESS_ALLOWED_ACE_TYPE` selects the `ACCESS_ALLOWED_ACE` layout.
            let allow = unsafe { &*(raw_ace.cast::<ACCESS_ALLOWED_ACE>()) };
            // SAFETY: `SidStart` is the first dword of the inline SID in `ACCESS_ALLOWED_ACE`.
            let sid = unsafe { sid_to_string((&allow.SidStart as *const u32 as *mut u32).cast()) }?;
            let grants_dir_write = (allow.Mask & generic_write != 0)
                || (allow.Mask & dir_write_pair == dir_write_pair);
            aces.push(DirAce {
                sid,
                kind: AceKind::Allow,
                grants_dir_write,
                blocks_dir_write: false,
            });
        } else if ace_type == ACCESS_DENIED_ACE_TYPE || ace_type == ACCESS_DENIED_CALLBACK_ACE_TYPE
        {
            // SAFETY: deny ACE variants share the `ACCESS_DENIED_ACE` prefix layout (`Mask` + `SidStart`).
            let deny = unsafe { &*(raw_ace.cast::<ACCESS_DENIED_ACE>()) };
            // SAFETY: `SidStart` is the first dword of the inline SID in `ACCESS_DENIED_ACE`.
            let sid = unsafe { sid_to_string((&deny.SidStart as *const u32 as *mut u32).cast()) }?;
            let blocks_dir_write = deny.Mask & (generic_write | dir_write_pair) != 0;
            aces.push(DirAce {
                sid,
                kind: AceKind::Deny,
                grants_dir_write: false,
                blocks_dir_write,
            });
        }
    }
    Ok((owner_sid, Some(aces)))
}
