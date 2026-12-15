//! Non-mutating, workspace-rooted, TOCTOU-resistant safe-open and directory-traversal layer.
//!
//! Security boundary and documented limitations:
//! - Unix uses descriptor-relative `openat` with `O_NOFOLLOW | O_CLOEXEC` (and `O_NONBLOCK` on
//!   child opens to prevent FIFO blocking), `fdopendir` for directory enumeration, and `fstat`
//!   post-open type verification without mutating permissions (`chmod`) or enforcing vault-only UIDs.
//! - Windows anchors the workspace root and traversed directories without `FILE_SHARE_DELETE`,
//!   opens targets with `FILE_FLAG_OPEN_REPARSE_POINT`, and verifies `GetFileInformationByHandle`
//!   (rejecting `FILE_ATTRIBUTE_REPARSE_POINT`) without enforcing vault-only ACLs.
//! - Residual limitations:
//!   1. Hardlinks inside the workspace pointing to out-of-workspace files on the same filesystem or
//!      NTFS volume share the underlying inode/MFT record and are not blocked by `O_NOFOLLOW` or
//!      `FILE_ATTRIBUTE_REPARSE_POINT`.
//!   2. Unix `openat` does not enforce `st_dev` / `RESOLVE_NO_XDEV`, so pre-existing mount points
//!      inside the workspace can be traversed (Windows NTFS mount points/junctions are blocked via
//!      `FILE_ATTRIBUTE_REPARSE_POINT`).
//!   3. Windows `list_child_names` calls `fs::read_dir` while `ancestors` locks the directory and
//!      its ancestors against rename/delete (`!FILE_SHARE_DELETE`), and each child is subsequently
//!      opened with `FILE_FLAG_OPEN_REPARSE_POINT` + handle verification.
//!   4. When paired with `ToolAuthorizationEngine`, policy evaluation operates on pathname inputs
//!      while this layer prevents symlink/reparse-point following and workspace escape at open time.

use std::ffi::{OsStr, OsString};
use std::fs;
#[cfg(unix)]
use std::io;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// Maximum directory recursion depth for workspace scanning.
pub const MAX_SCAN_DEPTH: usize = 32;

/// Maximum number of regular files scanned in a single workspace scan invocation.
pub const MAX_SCAN_FILES: usize = 5_000;

#[cfg(unix)]
unsafe fn errno_ptr() -> *mut libc::c_int {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly"
    ))]
    {
        libc::__error()
    }
    #[cfg(target_os = "linux")]
    {
        libc::__errno_location()
    }
}

/// Maximum number of directories visited in a single workspace scan invocation.
pub const MAX_SCAN_DIRS: usize = 1_000;

/// Maximum number of directory entries read from a single directory.
pub const MAX_DIR_ENTRIES: usize = 10_000;

/// Errors produced by the non-mutating workspace safe-open layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceOpenError {
    SymlinkOrReparse(String),
    WorkspaceEscape(String),
    NotFound(String),
    UnsupportedType(String),
    Io(String),
}

impl std::fmt::Display for WorkspaceOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WorkspaceOpenError::SymlinkOrReparse(msg)
            | WorkspaceOpenError::WorkspaceEscape(msg)
            | WorkspaceOpenError::NotFound(msg)
            | WorkspaceOpenError::UnsupportedType(msg)
            | WorkspaceOpenError::Io(msg) => write!(f, "{}", msg),
        }
    }
}

impl std::error::Error for WorkspaceOpenError {}

impl From<WorkspaceOpenError> for String {
    fn from(err: WorkspaceOpenError) -> Self {
        err.to_string()
    }
}

/// An opened, verified workspace filesystem object (either a regular file or directory).
pub enum WorkspaceObject {
    File(WorkspaceFile),
    Dir(WorkspaceDir),
}

/// An opened regular workspace file verified not to be a symlink or Windows reparse point.
///
/// On Windows, `_ancestors` keeps the anchored directory handles alive while reading.
pub struct WorkspaceFile {
    file: fs::File,
    full_path: PathBuf,
    #[cfg(windows)]
    _ancestors: Vec<Arc<WinHandleGuard>>,
}

impl WorkspaceFile {
    pub fn file(&self) -> &fs::File {
        &self.file
    }

    pub fn full_path(&self) -> &Path {
        &self.full_path
    }

    /// Reads file contents directly from the already-opened handle/descriptor without
    /// reopening by pathname. Returns `Ok(None)` if the file exceeds `max_bytes`.
    pub fn read_to_bytes_bounded(
        &mut self,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, WorkspaceOpenError> {
        let meta = self.file.metadata().map_err(|e| {
            WorkspaceOpenError::Io(format!(
                "Failed to inspect open file metadata for '{}': {}",
                self.full_path.display(),
                e
            ))
        })?;
        if !meta.is_file() {
            return Err(WorkspaceOpenError::UnsupportedType(format!(
                "Open target '{}' is not a regular file",
                self.full_path.display()
            )));
        }
        if meta.len() > max_bytes as u64 {
            return Ok(None);
        }

        let mut buf = Vec::with_capacity(meta.len().min(max_bytes as u64) as usize);
        let limit = (max_bytes as u64).saturating_add(1);
        (&mut self.file)
            .take(limit)
            .read_to_end(&mut buf)
            .map_err(|e| {
                WorkspaceOpenError::Io(format!(
                    "Failed to read open file '{}': {}",
                    self.full_path.display(),
                    e
                ))
            })?;
        if buf.len() > max_bytes {
            return Ok(None);
        }
        Ok(Some(buf))
    }
}

#[cfg(unix)]
struct FdGuard(libc::c_int);

#[cfg(unix)]
impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(windows)]
struct WinHandleGuard(*mut std::ffi::c_void);

#[cfg(windows)]
unsafe impl Send for WinHandleGuard {}
#[cfg(windows)]
unsafe impl Sync for WinHandleGuard {}

#[cfg(windows)]
impl Drop for WinHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != (-1isize as *mut std::ffi::c_void) {
            unsafe {
                crate::vault::win32::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn verify_windows_disk_handle(
    handle: *mut std::ffi::c_void,
    path: &Path,
    require_directory: bool,
) -> Result<crate::vault::win32::BY_HANDLE_FILE_INFORMATION, WorkspaceOpenError> {
    use crate::vault::win32;

    if unsafe { win32::GetFileType(handle) } != win32::FILE_TYPE_DISK {
        return Err(WorkspaceOpenError::UnsupportedType(format!(
            "Security Violation: Non-disk Windows handle is prohibited in workspace path '{}'.",
            path.display()
        )));
    }

    let mut info = win32::BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { win32::GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(WorkspaceOpenError::Io(format!(
            "Failed to query handle information for '{}'",
            path.display()
        )));
    }

    if (info.dwFileAttributes & win32::FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(WorkspaceOpenError::SymlinkOrReparse(format!(
            "Security Violation: Symlink/reparse target is prohibited in workspace path '{}'.",
            path.display()
        )));
    }

    if (info.dwFileAttributes & win32::FILE_ATTRIBUTE_DEVICE) != 0 {
        return Err(WorkspaceOpenError::UnsupportedType(format!(
            "Security Violation: Device target is prohibited in workspace path '{}'.",
            path.display()
        )));
    }

    if require_directory && (info.dwFileAttributes & win32::FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(WorkspaceOpenError::UnsupportedType(format!(
            "Workspace root '{}' is not a directory",
            path.display()
        )));
    }

    Ok(info)
}

/// An opened, anchored workspace directory verified not to be a symlink or reparse point.
#[derive(Clone)]
pub struct WorkspaceDir {
    full_path: PathBuf,
    rel_path: PathBuf,
    #[cfg(unix)]
    fd: Arc<FdGuard>,
    #[cfg(windows)]
    ancestors: Vec<Arc<WinHandleGuard>>,
}

impl WorkspaceDir {
    pub fn full_path(&self) -> &Path {
        &self.full_path
    }

    pub fn rel_path(&self) -> &Path {
        &self.rel_path
    }

    /// Lists child entry names inside this directory up to `MAX_DIR_ENTRIES`.
    ///
    /// - On Unix: enumerates directly from the already-open directory descriptor via `fdopendir`
    ///   (`fcntl(F_DUPFD_CLOEXEC)` + `lseek(0)` + `readdir`), never reopening the directory path.
    /// - On Windows: enumerates while the directory handle (and all ancestor handles back to the
    ///   workspace root) are held without `FILE_SHARE_DELETE`.
    pub fn list_child_names(&self) -> Result<Vec<OsString>, WorkspaceOpenError> {
        self.list_child_names_bounded(MAX_DIR_ENTRIES)
            .map(|(names, _)| names)
    }

    /// Lists child entry names inside this directory, capped at `max_entries`.
    /// Returns `(names, truncated)` where `truncated` is `true` if more entries existed.
    pub fn list_child_names_bounded(
        &self,
        max_entries: usize,
    ) -> Result<(Vec<OsString>, bool), WorkspaceOpenError> {
        #[cfg(unix)]
        {
            use std::ffi::CStr;
            use std::os::unix::ffi::OsStrExt;

            let dup_fd = unsafe { libc::fcntl(self.fd.0, libc::F_DUPFD_CLOEXEC, 0) };
            if dup_fd < 0 {
                return Err(WorkspaceOpenError::Io(format!(
                    "Failed to duplicate directory descriptor for '{}': {}",
                    self.full_path.display(),
                    io::Error::last_os_error()
                )));
            }
            unsafe {
                libc::lseek(dup_fd, 0, libc::SEEK_SET);
            }
            let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
            if dir_ptr.is_null() {
                let err = io::Error::last_os_error();
                unsafe {
                    libc::close(dup_fd);
                }
                return Err(WorkspaceOpenError::Io(format!(
                    "Failed to open directory stream for '{}': {}",
                    self.full_path.display(),
                    err
                )));
            }

            let mut names = Vec::new();
            loop {
                unsafe {
                    *errno_ptr() = 0;
                }
                let ent = unsafe { libc::readdir(dir_ptr) };
                if ent.is_null() {
                    let err_no = unsafe { *errno_ptr() };
                    unsafe {
                        libc::closedir(dir_ptr);
                    }
                    if err_no != 0 {
                        return Err(WorkspaceOpenError::Io(format!(
                            "Failed to read directory entry in '{}': {}",
                            self.full_path.display(),
                            io::Error::from_raw_os_error(err_no)
                        )));
                    }
                    break;
                }
                let c_name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
                let bytes = c_name.to_bytes();
                if bytes == b"." || bytes == b".." {
                    continue;
                }
                if names.len() >= max_entries {
                    unsafe {
                        libc::closedir(dir_ptr);
                    }
                    return Ok((names, true));
                }
                names.push(OsStr::from_bytes(bytes).to_os_string());
            }
            Ok((names, false))
        }

        #[cfg(windows)]
        {
            let entries = fs::read_dir(&self.full_path).map_err(|e| {
                WorkspaceOpenError::Io(format!(
                    "Failed to read directory '{}': {}",
                    self.full_path.display(),
                    e
                ))
            })?;
            let mut names = Vec::new();
            for entry_res in entries {
                let entry = entry_res.map_err(|e| {
                    WorkspaceOpenError::Io(format!(
                        "Failed to read directory entry in '{}': {}",
                        self.full_path.display(),
                        e
                    ))
                })?;
                if names.len() >= max_entries {
                    return Ok((names, true));
                }
                names.push(entry.file_name());
            }
            Ok((names, false))
        }

        #[cfg(not(any(unix, windows)))]
        {
            let entries = fs::read_dir(&self.full_path).map_err(|e| {
                WorkspaceOpenError::Io(format!(
                    "Failed to read directory '{}': {}",
                    self.full_path.display(),
                    e
                ))
            })?;
            let mut names = Vec::new();
            for entry_res in entries {
                let entry = entry_res.map_err(|e| {
                    WorkspaceOpenError::Io(format!(
                        "Failed to read directory entry in '{}': {}",
                        self.full_path.display(),
                        e
                    ))
                })?;
                if names.len() >= max_entries {
                    return Ok((names, true));
                }
                names.push(entry.file_name());
            }
            Ok((names, false))
        }
    }

    /// Safely opens a single direct child of this directory without following symlinks or
    /// Windows reparse points, and without mutating file permissions or ownership.
    pub fn open_child(&self, name: &OsStr) -> Result<WorkspaceObject, WorkspaceOpenError> {
        validate_single_child_name(name)?;

        let child_full = self.full_path.join(name);
        let child_rel = self.rel_path.join(name);

        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::io::FromRawFd;

            let c_name = CString::new(name.as_bytes()).map_err(|_| {
                WorkspaceOpenError::WorkspaceEscape(
                    "Invalid NUL byte in workspace path component".to_string(),
                )
            })?;

            let fd = unsafe {
                libc::openat(
                    self.fd.0,
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                    0,
                )
            };
            if fd < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ELOOP) {
                    return Err(WorkspaceOpenError::SymlinkOrReparse(format!(
                        "Security Violation: Symlink target is prohibited in workspace path '{}'.",
                        child_full.display()
                    )));
                }
                if err.kind() == io::ErrorKind::NotFound {
                    return Err(WorkspaceOpenError::NotFound(format!(
                        "Target path '{}' does not exist",
                        child_full.display()
                    )));
                }
                return Err(WorkspaceOpenError::Io(format!(
                    "Failed to safely open '{}' relative to parent descriptor: {}",
                    child_full.display(),
                    err
                )));
            }

            let guard = FdGuard(fd);
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(guard.0, &mut st) } < 0 {
                return Err(WorkspaceOpenError::Io(format!(
                    "Failed to stat opened descriptor for '{}': {}",
                    child_full.display(),
                    io::Error::last_os_error()
                )));
            }

            let file_type = st.st_mode & libc::S_IFMT;
            if file_type == libc::S_IFDIR {
                let raw_fd = guard.0;
                std::mem::forget(guard);
                return Ok(WorkspaceObject::Dir(WorkspaceDir {
                    full_path: child_full,
                    rel_path: child_rel,
                    fd: Arc::new(FdGuard(raw_fd)),
                }));
            }
            if file_type == libc::S_IFREG {
                let raw_fd = guard.0;
                std::mem::forget(guard);
                let file = unsafe { fs::File::from_raw_fd(raw_fd) };
                return Ok(WorkspaceObject::File(WorkspaceFile {
                    file,
                    full_path: child_full,
                }));
            }

            Err(WorkspaceOpenError::UnsupportedType(format!(
                "Target path '{}' is not a regular file or directory",
                child_full.display()
            )))
        }

        #[cfg(windows)]
        {
            use crate::vault::win32;
            use std::os::windows::io::FromRawHandle;

            let wide = win32::to_wide_null(&child_full);
            let flags = win32::FILE_FLAG_BACKUP_SEMANTICS | win32::FILE_FLAG_OPEN_REPARSE_POINT;

            // First try opening without FILE_SHARE_DELETE to lock directories against swaps.
            let mut handle = unsafe {
                win32::CreateFileW(
                    wide.as_ptr(),
                    win32::GENERIC_READ,
                    win32::FILE_SHARE_READ | win32::FILE_SHARE_WRITE,
                    std::ptr::null_mut(),
                    win32::OPEN_EXISTING,
                    flags,
                    std::ptr::null_mut(),
                )
            };

            let mut used_delete_share = false;
            if handle == (-1isize as *mut std::ffi::c_void) || handle.is_null() {
                let err = unsafe { win32::GetLastError() };
                if err == 32 {
                    // ERROR_SHARING_VIOLATION: another process (e.g. an editor) may hold a file
                    // open with FILE_SHARE_DELETE. Retry with FILE_SHARE_DELETE ONLY if it is
                    // verified below to be a regular file (never a directory or reparse point).
                    handle = unsafe {
                        win32::CreateFileW(
                            wide.as_ptr(),
                            win32::GENERIC_READ,
                            win32::FILE_SHARE_READ
                                | win32::FILE_SHARE_WRITE
                                | win32::FILE_SHARE_DELETE,
                            std::ptr::null_mut(),
                            win32::OPEN_EXISTING,
                            flags,
                            std::ptr::null_mut(),
                        )
                    };
                    used_delete_share = true;
                }
            }

            if handle == (-1isize as *mut std::ffi::c_void) || handle.is_null() {
                let err = unsafe { win32::GetLastError() };
                if err == 2 || err == 3 {
                    return Err(WorkspaceOpenError::NotFound(format!(
                        "Target path '{}' does not exist",
                        child_full.display()
                    )));
                }
                return Err(WorkspaceOpenError::Io(format!(
                    "Failed to open handle for '{}' (Win32 error: {})",
                    child_full.display(),
                    err
                )));
            }

            let guard = WinHandleGuard(handle);
            let info = verify_windows_disk_handle(guard.0, &child_full, false)?;

            if (info.dwFileAttributes & win32::FILE_ATTRIBUTE_DIRECTORY) != 0 {
                if used_delete_share {
                    return Err(WorkspaceOpenError::Io(format!(
                        "Directory '{}' could not be anchored exclusively against rename/delete",
                        child_full.display()
                    )));
                }
                let raw = guard.0;
                std::mem::forget(guard);
                let mut next_ancestors = self.ancestors.clone();
                next_ancestors.push(Arc::new(WinHandleGuard(raw)));
                return Ok(WorkspaceObject::Dir(WorkspaceDir {
                    full_path: child_full,
                    rel_path: child_rel,
                    ancestors: next_ancestors,
                }));
            }

            let raw = guard.0;
            std::mem::forget(guard);
            let file = unsafe { fs::File::from_raw_handle(raw as std::os::windows::io::RawHandle) };
            Ok(WorkspaceObject::File(WorkspaceFile {
                file,
                full_path: child_full,
                _ancestors: self.ancestors.clone(),
            }))
        }

        #[cfg(not(any(unix, windows)))]
        {
            let meta = fs::symlink_metadata(&child_full)
                .map_err(|e| WorkspaceOpenError::NotFound(e.to_string()))?;
            if meta.file_type().is_symlink() {
                return Err(WorkspaceOpenError::SymlinkOrReparse(format!(
                    "Security Violation: Symlink target is prohibited in workspace path '{}'.",
                    child_full.display()
                )));
            }
            if meta.is_dir() {
                Ok(WorkspaceObject::Dir(WorkspaceDir {
                    full_path: child_full,
                    rel_path: child_rel,
                }))
            } else if meta.is_file() {
                let file = fs::File::open(&child_full)
                    .map_err(|e| WorkspaceOpenError::Io(e.to_string()))?;
                Ok(WorkspaceObject::File(WorkspaceFile {
                    file,
                    full_path: child_full,
                }))
            } else {
                Err(WorkspaceOpenError::UnsupportedType(
                    "Target path is not a regular file or directory".to_string(),
                ))
            }
        }
    }
}

/// Pinned trusted workspace root directory.
pub struct WorkspaceRoot {
    root_dir: WorkspaceDir,
}

impl WorkspaceRoot {
    /// Pins a trusted workspace root directory without mutating permissions or ownership.
    pub fn pin(workspace_root: &Path) -> Result<Self, WorkspaceOpenError> {
        let canonical =
            crate::agent_session::resolve_workspace_path(workspace_root).map_err(|e| {
                WorkspaceOpenError::WorkspaceEscape(format!(
                    "Invalid workspace root '{}': {}",
                    workspace_root.display(),
                    e
                ))
            })?;

        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;

            let c_root = CString::new(canonical.as_os_str().as_bytes()).map_err(|_| {
                WorkspaceOpenError::WorkspaceEscape(
                    "Invalid NUL byte in workspace root".to_string(),
                )
            })?;

            let fd = unsafe {
                libc::open(
                    c_root.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0,
                )
            };
            if fd < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ELOOP) {
                    return Err(WorkspaceOpenError::SymlinkOrReparse(format!(
                        "Security Violation: Workspace root '{}' is a symlink.",
                        canonical.display()
                    )));
                }
                return Err(WorkspaceOpenError::Io(format!(
                    "Failed to pin workspace root '{}': {}",
                    canonical.display(),
                    err
                )));
            }

            let guard = FdGuard(fd);
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(guard.0, &mut st) } < 0 {
                return Err(WorkspaceOpenError::Io(format!(
                    "Failed to stat pinned workspace root '{}': {}",
                    canonical.display(),
                    io::Error::last_os_error()
                )));
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return Err(WorkspaceOpenError::UnsupportedType(format!(
                    "Workspace root '{}' is not a directory",
                    canonical.display()
                )));
            }

            let raw_fd = guard.0;
            std::mem::forget(guard);
            Ok(Self {
                root_dir: WorkspaceDir {
                    full_path: canonical,
                    rel_path: PathBuf::new(),
                    fd: Arc::new(FdGuard(raw_fd)),
                },
            })
        }

        #[cfg(windows)]
        {
            use crate::vault::win32;

            let wide = win32::to_wide_null(&canonical);
            let handle = unsafe {
                win32::CreateFileW(
                    wide.as_ptr(),
                    win32::GENERIC_READ,
                    win32::FILE_SHARE_READ | win32::FILE_SHARE_WRITE,
                    std::ptr::null_mut(),
                    win32::OPEN_EXISTING,
                    win32::FILE_FLAG_BACKUP_SEMANTICS | win32::FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                )
            };
            if handle == (-1isize as *mut std::ffi::c_void) || handle.is_null() {
                let err = unsafe { win32::GetLastError() };
                return Err(WorkspaceOpenError::Io(format!(
                    "Failed to pin workspace root '{}' (Win32 error: {})",
                    canonical.display(),
                    err
                )));
            }

            let guard = WinHandleGuard(handle);
            let _info = verify_windows_disk_handle(guard.0, &canonical, true)?;

            let raw = guard.0;
            std::mem::forget(guard);
            Ok(Self {
                root_dir: WorkspaceDir {
                    full_path: canonical,
                    rel_path: PathBuf::new(),
                    ancestors: vec![Arc::new(WinHandleGuard(raw))],
                },
            })
        }

        #[cfg(not(any(unix, windows)))]
        {
            Ok(Self {
                root_dir: WorkspaceDir {
                    full_path: canonical,
                    rel_path: PathBuf::new(),
                },
            })
        }
    }

    pub fn root_path(&self) -> &Path {
        self.root_dir.full_path()
    }

    pub fn root_dir(&self) -> WorkspaceDir {
        self.root_dir.clone()
    }

    /// Safely opens a target path inside the pinned workspace without following symlinks or
    /// Windows reparse points at any component.
    pub fn open_target(&self, target: &Path) -> Result<WorkspaceObject, WorkspaceOpenError> {
        let rel_components = relative_components_within_root(self.root_path(), target)?;
        if rel_components.is_empty() {
            return Ok(WorkspaceObject::Dir(self.root_dir()));
        }

        let mut current = self.root_dir();
        let last_idx = rel_components.len() - 1;
        for (idx, comp) in rel_components.iter().enumerate() {
            match current.open_child(comp)? {
                WorkspaceObject::Dir(next_dir) => {
                    if idx == last_idx {
                        return Ok(WorkspaceObject::Dir(next_dir));
                    }
                    current = next_dir;
                }
                WorkspaceObject::File(file) => {
                    if idx == last_idx {
                        return Ok(WorkspaceObject::File(file));
                    }
                    return Err(WorkspaceOpenError::Io(format!(
                        "Intermediate path component '{}' is not a directory",
                        file.full_path().display()
                    )));
                }
            }
        }
        unreachable!("rel_components is non-empty")
    }
}

fn validate_single_child_name(name: &OsStr) -> Result<(), WorkspaceOpenError> {
    if name.is_empty() {
        return Err(WorkspaceOpenError::WorkspaceEscape(
            "Empty workspace path component is prohibited".to_string(),
        ));
    }
    let lossy = name.to_string_lossy();
    if lossy.contains('\0')
        || lossy == "."
        || lossy == ".."
        || lossy.contains('/')
        || lossy.contains('\\')
    {
        return Err(WorkspaceOpenError::WorkspaceEscape(format!(
            "Invalid workspace child component '{}'",
            lossy
        )));
    }
    #[cfg(windows)]
    {
        if lossy.contains(':') {
            return Err(WorkspaceOpenError::WorkspaceEscape(format!(
                "NTFS alternate data stream syntax '{}' is prohibited",
                lossy
            )));
        }
        if lossy.ends_with('.') || lossy.ends_with(' ') {
            return Err(WorkspaceOpenError::WorkspaceEscape(format!(
                "Windows trailing dot or space in component '{}' is prohibited",
                lossy
            )));
        }
        if is_windows_reserved_device_name(&lossy) {
            return Err(WorkspaceOpenError::UnsupportedType(format!(
                "Windows reserved device name '{}' is prohibited",
                lossy
            )));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_windows_reserved_device_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches(['.', ' ']);
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(['.', ' ']);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "CONIN$"
            | "CONOUT$"
            | "CLOCK$"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM¹"
            | "COM²"
            | "COM³"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT¹"
            | "LPT²"
            | "LPT³"
    )
}

fn relative_components_within_root(
    root: &Path,
    target: &Path,
) -> Result<Vec<OsString>, WorkspaceOpenError> {
    if target.as_os_str().is_empty() {
        return Err(WorkspaceOpenError::WorkspaceEscape(
            "Empty target path is prohibited".to_string(),
        ));
    }

    for comp in target.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(WorkspaceOpenError::WorkspaceEscape(
                "Parent directory traversal ('..') is prohibited".to_string(),
            ));
        }
    }

    if target.is_relative() {
        let mut out = Vec::new();
        for comp in target.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(s) => out.push(s.to_os_string()),
                _ => {
                    return Err(WorkspaceOpenError::WorkspaceEscape(
                        "Invalid relative path component".to_string(),
                    ));
                }
            }
        }
        return Ok(out);
    }

    #[cfg(windows)]
    {
        use std::path::Prefix;

        #[derive(PartialEq, Eq)]
        enum WinSeg {
            Disk(u8),
            Unc(String, String),
            Root,
            Normal(String),
        }

        fn to_win_segs(p: &Path) -> Option<Vec<(WinSeg, Option<OsString>)>> {
            let mut segs = Vec::new();
            for c in p.components() {
                match c {
                    Component::Prefix(pref) => match pref.kind() {
                        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                            segs.push((WinSeg::Disk(d.to_ascii_uppercase()), None));
                        }
                        Prefix::UNC(s, sh) | Prefix::VerbatimUNC(s, sh) => {
                            segs.push((
                                WinSeg::Unc(
                                    s.to_string_lossy().to_ascii_lowercase(),
                                    sh.to_string_lossy().to_ascii_lowercase(),
                                ),
                                None,
                            ));
                        }
                        Prefix::DeviceNS(_) | Prefix::Verbatim(_) => return None,
                    },
                    Component::RootDir => segs.push((WinSeg::Root, None)),
                    Component::CurDir => {}
                    Component::ParentDir => return None,
                    Component::Normal(os) => {
                        segs.push((
                            WinSeg::Normal(os.to_string_lossy().to_ascii_lowercase()),
                            Some(os.to_os_string()),
                        ));
                    }
                }
            }
            Some(segs)
        }

        let Some(root_segs) = to_win_segs(root) else {
            return Err(WorkspaceOpenError::WorkspaceEscape(
                "Invalid Windows workspace root".to_string(),
            ));
        };
        let Some(target_segs) = to_win_segs(target) else {
            return Err(WorkspaceOpenError::WorkspaceEscape(
                "Invalid Windows target path".to_string(),
            ));
        };
        if target_segs.len() < root_segs.len() {
            return Err(WorkspaceOpenError::WorkspaceEscape(format!(
                "Target path '{}' escapes workspace '{}'",
                target.display(),
                root.display()
            )));
        }
        let mut prefix_mismatch = false;
        for i in 0..root_segs.len() {
            if root_segs[i].0 != target_segs[i].0 {
                prefix_mismatch = true;
                break;
            }
        }
        if prefix_mismatch {
            // Handle Windows 8.3 short-path aliases (e.g. RUNNER~1 vs runneradmin) on the root
            // ancestor without trusting or canonicalizing any child component inside the workspace.
            let target_prefix: PathBuf = target
                .components()
                .filter(|c| !matches!(c, Component::CurDir))
                .take(root_segs.len())
                .collect();
            let prefix_ok = std::fs::symlink_metadata(&target_prefix)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
                && std::fs::canonicalize(&target_prefix)
                    .ok()
                    .and_then(|c| to_win_segs(&c))
                    .as_ref()
                    == Some(&root_segs);
            if !prefix_ok {
                return Err(WorkspaceOpenError::WorkspaceEscape(format!(
                    "Target path '{}' escapes workspace '{}'",
                    target.display(),
                    root.display()
                )));
            }
        }
        let mut out = Vec::new();
        for (_, raw_os) in target_segs.into_iter().skip(root_segs.len()) {
            if let Some(os) = raw_os {
                out.push(os);
            }
        }
        Ok(out)
    }

    #[cfg(not(windows))]
    {
        if let Ok(stripped) = target.strip_prefix(root) {
            let mut out = Vec::new();
            for comp in stripped.components() {
                match comp {
                    Component::CurDir => {}
                    Component::Normal(s) => out.push(s.to_os_string()),
                    _ => {
                        return Err(WorkspaceOpenError::WorkspaceEscape(
                            "Invalid path component after workspace prefix".to_string(),
                        ));
                    }
                }
            }
            return Ok(out);
        }

        // Handle OS-level ancestor symlink/firmlink aliases (e.g. macOS /var -> /private/var,
        // /tmp -> /private/tmp, /home -> /System/Volumes/Data/home) where the canonical root
        // may have a different component depth than the non-canonical ancestor prefix.
        let target_comps: Vec<Component<'_>> = target
            .components()
            .filter(|c| !matches!(c, Component::CurDir))
            .collect();
        for split_idx in 1..=target_comps.len() {
            let target_prefix: PathBuf = target_comps[..split_idx].iter().collect();
            if std::fs::canonicalize(&target_prefix).ok().as_deref() == Some(root) {
                let mut out = Vec::new();
                for comp in &target_comps[split_idx..] {
                    match comp {
                        Component::Normal(s) => out.push(s.to_os_string()),
                        _ => {
                            return Err(WorkspaceOpenError::WorkspaceEscape(
                                "Invalid path component after workspace prefix".to_string(),
                            ));
                        }
                    }
                }
                return Ok(out);
            }
        }

        Err(WorkspaceOpenError::WorkspaceEscape(format!(
            "Target path '{}' escapes workspace '{}'",
            target.display(),
            root.display()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_relative_components_within_root_rejects_escape_and_traversal() {
        let base = std::env::temp_dir().join(format!("sg_ws_fs_rel_{}", std::process::id()));
        let ws = base.join("proj");
        let outside = base.join("outside");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let canon_ws = std::fs::canonicalize(&ws).unwrap();
        let ok_rel = relative_components_within_root(&canon_ws, &ws.join("src").join("app.rs"))
            .expect("workspace file with alias/canonical root must resolve");
        assert_eq!(
            ok_rel,
            vec![OsString::from("src"), OsString::from("app.rs")]
        );

        let trav = relative_components_within_root(&canon_ws, &ws.join("..").join("outside"));
        assert!(matches!(trav, Err(WorkspaceOpenError::WorkspaceEscape(_))));

        let esc = relative_components_within_root(&canon_ws, &outside.join("secret.txt"));
        assert!(matches!(esc, Err(WorkspaceOpenError::WorkspaceEscape(_))));

        let _ = std::fs::remove_dir_all(&base);
    }
}
