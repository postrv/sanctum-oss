//! Inspect the DACL installed by the public private-file APIs using native Windows readback.
#![cfg(windows)]
#![allow(clippy::expect_used, unsafe_code)]

use std::ffi::c_void;
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use sanctum_types::fs_safety::{ensure_secure_dir, safe_append_open, write_private_file};
use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    EqualSid, GetAce, GetSecurityDescriptorControl, GetTokenInformation, TokenUser,
    ACCESS_ALLOWED_ACE, ACE_HEADER, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
    INHERITED_ACE, OBJECT_INHERIT_ACE, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

struct Descriptor(*mut c_void);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: GetNamedSecurityInfoW allocated this descriptor and transferred ownership.
        unsafe { LocalFree(self.0) };
    }
}

fn process_user() -> Vec<usize> {
    let mut raw = ptr::null_mut();
    // SAFETY: GetCurrentProcess yields a process pseudo-handle; raw is a writable out parameter.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw) };
    assert_ne!(
        ok,
        0,
        "opening process token: {}",
        io::Error::last_os_error()
    );
    // SAFETY: OpenProcessToken returned an owned, non-pseudo handle on success.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut size = 0;
    // SAFETY: the documented length query takes a null output buffer of length zero.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &raw mut size,
        )
    };
    assert!(size as usize >= size_of::<TOKEN_USER>());
    // The buffer must be pointer-aligned and retain its address until EqualSid has finished.
    let mut buffer = vec![0_usize; (size as usize).div_ceil(size_of::<usize>())];
    // SAFETY: buffer spans at least size writable bytes. The returned TOKEN_USER refers into it.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &raw mut size,
        )
    };
    assert_ne!(
        ok,
        0,
        "reading process token: {}",
        io::Error::last_os_error()
    );
    buffer
}

fn assert_private_dacl(path: &Path, mask: u32, flags: u32) {
    let path_wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut acl = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // SAFETY: the path is null terminated. Unrequested outputs are null; the DACL refers into descriptor.
    let result = unsafe {
        GetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut acl,
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    assert_eq!(
        result,
        ERROR_SUCCESS,
        "reading the DACL of {}",
        path.display()
    );
    assert!(!descriptor.is_null() && !acl.is_null());
    let descriptor = Descriptor(descriptor);
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: descriptor owns a live Windows security descriptor and both output fields are writable.
    let ok =
        unsafe { GetSecurityDescriptorControl(descriptor.0, &raw mut control, &raw mut revision) };
    assert_ne!(ok, 0);
    assert_eq!(
        control & SE_DACL_PROTECTED != 0,
        flags & INHERITED_ACE == 0,
        "unexpected inheritance protection on {}",
        path.display()
    );
    // SAFETY: GetNamedSecurityInfoW returned a nonnull ACL within the live descriptor.
    assert_eq!(unsafe { (*acl).AceCount }, 1, "expected exactly one ACE");
    let mut ace = ptr::null_mut();
    // SAFETY: the DACL contains the requested entry; ace remains valid while descriptor lives.
    assert_ne!(unsafe { GetAce(acl, 0, &raw mut ace) }, 0);
    assert!(!ace.is_null());
    // SAFETY: GetAce returns a valid entry beginning with ACE_HEADER. Type zero is ACCESS_ALLOWED_ACE_TYPE.
    let header = unsafe { &*ace.cast::<ACE_HEADER>() };
    assert_eq!(header.AceType, 0, "the only ACE must grant access");
    assert_eq!(u32::from(header.AceFlags), flags);
    // SAFETY: the header identifies an access-allowed ACE, with SID bytes starting at SidStart.
    let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
    assert_eq!(
        allowed.Mask,
        mask,
        "owner access mask for {}",
        path.display()
    );
    let user = process_user();
    // SAFETY: both SID pointers are live Windows-owned representations backed by user and descriptor.
    let same = unsafe {
        EqualSid(
            (&raw const allowed.SidStart).cast_mut().cast(),
            (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
        )
    };
    assert_ne!(same, 0, "the sole grantee must be the current process user");
}

#[test]
fn private_files_and_directories_have_only_the_requested_owner_rights() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let private = root.path().join("private");
    // The CLI secures an existing directory, including children with inherited ACLs.
    fs::create_dir(&private)?;
    fs::write(private.join("existing"), b"preserve")?;
    ensure_secure_dir(&private)?;
    let read_only = private.join("read-only");
    let writable = private.join("writable");
    write_private_file(&read_only, b"read only", 0o400)?;
    write_private_file(&read_only, b"renewed", 0o400)?;
    assert_eq!(fs::read(&read_only)?, b"renewed");
    write_private_file(&writable, b"writable", 0o600)?;
    ensure_secure_dir(&private)?;
    drop(safe_append_open(&writable)?);

    assert_private_dacl(
        &private,
        FILE_ALL_ACCESS,
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
    );
    assert_private_dacl(&private.join("existing"), FILE_ALL_ACCESS, INHERITED_ACE);
    assert_private_dacl(&read_only, FILE_GENERIC_READ, 0);
    assert_private_dacl(
        &writable,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE,
        0,
    );
    Ok(())
}

#[test]
fn private_writes_reject_file_reparse_points() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let target = root.path().join("target");
    let link = root.path().join("link");
    fs::write(&target, b"original")?;
    if let Err(error) = std::os::windows::fs::symlink_file(&target, &link) {
        // Creating symbolic links may require Developer Mode or SeCreateSymbolicLinkPrivilege.
        if error.raw_os_error() == Some(1314) {
            return Ok(());
        }
        return Err(error);
    }
    assert!(write_private_file(&link, b"replacement", 0o600).is_err());
    assert!(safe_append_open(&link).is_err());
    assert_eq!(fs::read(target)?, b"original");
    Ok(())
}
