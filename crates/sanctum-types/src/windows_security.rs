//! Windows security helpers for current-user scoped IPC and files.

#![cfg_attr(not(windows), allow(dead_code))]

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::io;
#[cfg(windows)]
use std::path::Path;

#[cfg(windows)]
use windows_sys::Win32::Foundation::LocalFree;
#[cfg(windows)]
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
#[cfg(windows)]
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

/// File access rights used when applying Windows ACLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsAclAccess {
    /// Current user may read only.
    Read,
    /// Current user may read and write.
    ReadWrite,
    /// Current user has full control, inherited by children.
    DirectoryFullControl,
}

/// Return the access level that corresponds to a Unix-style owner mode.
#[must_use]
pub const fn acl_access_for_owner_mode(mode: u32) -> WindowsAclAccess {
    if mode & 0o200 == 0 {
        WindowsAclAccess::Read
    } else {
        WindowsAclAccess::ReadWrite
    }
}

/// Build the protected DACL SDDL used for Sanctum named pipes.
#[must_use]
pub fn named_pipe_security_sddl(user_sid: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user_sid})")
}

/// Sanitize a username or path component for use in a named pipe name.
#[must_use]
pub fn sanitize_pipe_component(component: &str) -> String {
    let sanitized: String = component
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('-');
    if trimmed.is_empty() {
        "user".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(windows)]
#[must_use]
pub fn current_username_for_endpoint() -> Option<String> {
    std::env::var("USER")
        .ok()
        .or_else(|| std::env::var("USERNAME").ok())
        .filter(|value| !value.is_empty())
        .map(|value| sanitize_pipe_component(&value))
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn current_user_sid() -> io::Result<String> {
    use std::ffi::CStr;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidA;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // TokenUser returns a TOKEN_USER with its variable length SID in the same buffer.
    #[repr(C)]
    struct TokenBuffer {
        user: TOKEN_USER,
        sid: [u8; SECURITY_MAX_SID_SIZE as usize],
    }
    let mut buffer = TokenBuffer {
        user: TOKEN_USER::default(),
        sid: [0; SECURITY_MAX_SID_SIZE as usize],
    };
    let mut token = std::ptr::null_mut();
    // SAFETY: the pseudo-handle belongs to this process; success returns one owned token handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken succeeded; OwnedHandle closes this handle exactly once.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let size = u32::try_from(std::mem::size_of::<TokenBuffer>())
        .map_err(|_| io::Error::other("token buffer exceeds Win32 size limit"))?;
    let mut returned = 0;
    // SAFETY: buffer has space and alignment for a TOKEN_USER and a maximum-size SID.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            (&raw mut buffer).cast(),
            size,
            &raw mut returned,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut string_sid = std::ptr::null_mut();
    // SAFETY: the token buffer stays live while Windows converts its SID to an allocated ASCII string.
    if unsafe { ConvertSidToStringSidA(buffer.user.User.Sid, &raw mut string_sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: ConvertSidToStringSidA returned a NUL-terminated string allocated by LocalAlloc.
    let sid = unsafe { CStr::from_ptr(string_sid.cast()) }
        .to_str()
        .map(str::to_owned);
    unsafe {
        LocalFree(string_sid.cast());
    }
    sid.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Check the final path component before using it as private storage.
///
/// # Errors
///
/// Returns an error if the metadata cannot be read or identifies a reparse point.
#[cfg(windows)]
pub fn reject_reparse_point(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to use reparse point: {}", path.display()),
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub fn restrict_path_to_current_user(path: &Path, access: WindowsAclAccess) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_READ_ATTRIBUTES, FILE_TRAVERSE, READ_CONTROL, WRITE_DAC,
    };

    // SetSecurityInfo propagates inheritable ACEs to existing children. It must
    // be able to inspect the DACL, enumerate the directory and traverse it.
    let handle_rights = match access {
        WindowsAclAccess::DirectoryFullControl => FILE_GENERIC_READ | FILE_TRAVERSE | WRITE_DAC,
        WindowsAclAccess::Read | WindowsAclAccess::ReadWrite => {
            FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC
        }
    };
    let file = std::fs::File::options()
        .read(true)
        .access_mode(handle_rights)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("opening {} to secure its ACL: {error}", path.display()),
            )
        })?;
    restrict_file_to_current_user(&file, access).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("securing the ACL of {}: {error}", path.display()),
        )
    })
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub fn restrict_file_to_current_user(
    file: &std::fs::File,
    access: WindowsAclAccess,
) -> io::Result<()> {
    use std::os::windows::{fs::MetadataExt, io::AsRawHandle};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Security::Authorization::{SetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT, FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    };

    let metadata = file.metadata()?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to set ACL on a reparse point",
        ));
    }
    let directory = access == WindowsAclAccess::DirectoryFullControl;
    if (directory && !metadata.is_dir()) || (!directory && !metadata.is_file()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unexpected object type for ACL",
        ));
    }
    let (flags, rights) = match access {
        WindowsAclAccess::Read => ("", FILE_GENERIC_READ),
        // Preserve Windows Modify, including deletion for atomic replacement.
        WindowsAclAccess::ReadWrite => (
            "",
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE,
        ),
        WindowsAclAccess::DirectoryFullControl => ("OICI", FILE_ALL_ACCESS),
    };
    let sid = current_user_sid()?;
    let descriptor =
        CurrentUserSecurityAttributes::from_sddl(&format!("D:P(A;{flags};0x{rights:x};;;{sid})"))?;
    let mut acl = std::ptr::null_mut();
    let (mut present, mut defaulted) = (0, 0);
    // SAFETY: descriptor owns its DACL; all three outputs are valid for this call.
    if unsafe {
        GetSecurityDescriptorDacl(
            descriptor.descriptor,
            &raw mut present,
            &raw mut acl,
            &raw mut defaulted,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if present == 0 || acl.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a non-null protected DACL",
        ));
    }
    // SAFETY: the validated handle and descriptor stay live. Only the DACL is replaced.
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            acl,
            std::ptr::null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    Ok(())
}

#[cfg(windows)]
pub struct CurrentUserSecurityAttributes {
    attrs: SECURITY_ATTRIBUTES,
    descriptor: PSECURITY_DESCRIPTOR,
}

#[cfg(windows)]
impl CurrentUserSecurityAttributes {
    pub fn for_named_pipe() -> io::Result<Self> {
        let sid = current_user_sid()?;
        Self::from_sddl(&named_pipe_security_sddl(&sid))
    }

    pub const fn as_mut_ptr(&mut self) -> *mut c_void {
        std::ptr::addr_of_mut!(self.attrs).cast()
    }

    #[allow(unsafe_code)]
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let mut wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `wide` is null-terminated and lives for the duration of the
        // call. The API writes an allocated self-relative security descriptor
        // to `descriptor`, which this type releases with LocalFree in Drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_mut_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || descriptor.is_null() {
            return Err(io::Error::last_os_error());
        }
        let attrs_len =
            u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SECURITY_ATTRIBUTES size does not fit u32",
                )
            })?;
        Ok(Self {
            attrs: SECURITY_ATTRIBUTES {
                nLength: attrs_len,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            },
            descriptor,
        })
    }
}

#[cfg(windows)]
impl Drop for CurrentUserSecurityAttributes {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.descriptor.is_null() {
            // SAFETY: `descriptor` was allocated by
            // ConvertStringSecurityDescriptorToSecurityDescriptorW and has not
            // been freed yet; LocalFree is the documented deallocator.
            let _ = unsafe { LocalFree(self.descriptor) };
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn named_pipe_sddl_is_current_user_only_plus_system_admins() {
        let sddl = named_pipe_security_sddl("S-1-5-21-1-2-3-1001");
        assert!(sddl.contains("D:P"));
        assert!(sddl.contains("(A;;GA;;;SY)"));
        assert!(sddl.contains("(A;;GA;;;BA)"));
        assert!(sddl.contains("(A;;GA;;;S-1-5-21-1-2-3-1001)"));
        assert!(!sddl.contains("WD"));
        assert!(!sddl.contains("BU"));
    }

    #[test]
    fn owner_mode_maps_to_acl_access() {
        assert_eq!(acl_access_for_owner_mode(0o400), WindowsAclAccess::Read);
        assert_eq!(
            acl_access_for_owner_mode(0o600),
            WindowsAclAccess::ReadWrite
        );
    }

    #[test]
    fn pipe_component_sanitizes_path_like_values() {
        assert_eq!(
            sanitize_pipe_component("DOMAIN\\Alice Smith"),
            "DOMAIN-Alice-Smith"
        );
        assert_eq!(sanitize_pipe_component("@@@"), "user");
    }
}
