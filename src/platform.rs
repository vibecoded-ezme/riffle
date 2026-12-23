use std::fs::{File, Metadata};
use std::io;
use std::path::Path;

/// Verifies that an open file is a regular, singly-linked file owned by the
/// current user, is not a symlink or reparse point, and returns its metadata.
pub fn verify_private_file(file: &File) -> io::Result<Metadata> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    platform_verify(file, &metadata)?;
    Ok(metadata)
}

/// Returns the disk space currently allocated to a regular file, if known.
/// Used to avoid double-counting an existing output that is overwritten in
/// place.
pub fn allocated_size(path: &Path) -> io::Result<u64> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Ok(0);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(metadata.blocks().saturating_mul(512))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetCompressedFileSizeW;
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut high = 0u32;
        let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
        if low == u32::MAX {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                return Ok(metadata.len());
            }
        }
        Ok(((high as u64) << 32) | low as u64)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(metadata.len())
    }
}

#[cfg(unix)]
fn platform_verify(_file: &File, metadata: &Metadata) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if metadata.nlink() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "file has multiple hard links",
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "file is not owned by the current user",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn platform_verify(file: &File, _metadata: &Metadata) -> io::Result<()> {
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, TokenOwner, TokenUser, ACL, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    struct LocalGuard(*mut core::ffi::c_void);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0 as _);
            }
        }
    }

    let handle = file.as_raw_handle() as HANDLE;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file is a symlink or reparse point",
        ));
    }
    if info.nNumberOfLinks > 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "file has multiple hard links",
        ));
    }

    let mut token: HANDLE = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _token_guard = HandleGuard(token);

    unsafe fn token_information(
        token: HANDLE,
        class: TOKEN_INFORMATION_CLASS,
    ) -> io::Result<Vec<usize>> {
        let mut needed: u32 = 0;
        GetTokenInformation(token, class, ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let words = (needed as usize).div_ceil(size_of::<usize>());
        let mut buffer = vec![0usize; words];
        if GetTokenInformation(
            token,
            class,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(buffer)
    }

    let user_buffer = unsafe { token_information(token, TokenUser)? };
    let owner_buffer = unsafe { token_information(token, TokenOwner)? };
    let user_sid = unsafe { (*(user_buffer.as_ptr() as *const TOKEN_USER)).User.Sid };
    let default_owner_sid = unsafe { (*(owner_buffer.as_ptr() as *const TOKEN_OWNER)).Owner };

    let mut owner: PSID = ptr::null_mut();
    let mut group: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sacl: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _descriptor_guard = LocalGuard(descriptor);
    let owned = !owner.is_null()
        && unsafe {
            EqualSid(owner, user_sid) != 0
                || (!default_owner_sid.is_null() && EqualSid(owner, default_owner_sid) != 0)
        };
    if !owned {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "file is not owned by the current user",
        ));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn platform_verify(_file: &File, _metadata: &Metadata) -> io::Result<()> {
    Ok(())
}

/// Best-effort flush of the directory entry for `path`.
pub fn sync_parent(path: &Path) {
    let Some(parent) = path.parent() else {
        return;
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    #[cfg(unix)]
    {
        if let Ok(directory) = std::fs::File::open(parent) {
            let _ = directory.sync_all();
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FlushFileBuffers, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        options.custom_flags(flags);
        let directory = options.open(parent).or_else(|_| {
            let mut write_options = std::fs::OpenOptions::new();
            write_options.read(true).write(true);
            write_options.custom_flags(flags);
            write_options.open(parent)
        });
        if let Ok(directory) = directory {
            unsafe {
                let _ = FlushFileBuffers(directory.as_raw_handle() as _);
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = parent;
    }
}
