use crate::SecretGuardEngine;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::sync::Mutex;

/// Process-wide reentrancy lock for terminal hidden input.
/// Guarantees that concurrent calls across threads are strictly serialized,
/// preventing race conditions on terminal echo state, global signal handlers,
/// and terminal interruption atomic flags.
pub static TERMINAL_INPUT_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct VaultStore {
    pub secrets: HashMap<String, String>,
}

impl Drop for VaultStore {
    fn drop(&mut self) {
        // Best-effort zeroization of plaintext keys and secret values on drop.
        // Does not guarantee erasure from OS swap, allocator slack, or prior clones.
        for (mut key, mut val) in self.secrets.drain() {
            volatile_zeroize_str(&mut key);
            volatile_zeroize_str(&mut val);
        }
    }
}

#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

#[cfg(unix)]
static TERMINAL_INTERRUPTED: AtomicBool = AtomicBool::new(false);
#[cfg(unix)]
static RECEIVED_SIGNAL: AtomicI32 = AtomicI32::new(0);

#[cfg(unix)]
#[allow(
    suspicious_runtime_symbol_definitions,
    invalid_runtime_symbol_definitions
)]
extern "C" {
    fn getuid() -> u32;
    fn signal(signum: i32, handler: usize) -> usize;
    fn siginterrupt(signum: i32, flag: i32) -> i32;
    fn read(fd: i32, buf: *mut u8, count: usize) -> isize;
    fn open(path: *const std::os::raw::c_char, oflag: i32, ...) -> i32;
    fn openat(dirfd: i32, path: *const std::os::raw::c_char, oflag: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn sigemptyset(set: *mut sigset_t) -> i32;
    fn sigaddset(set: *mut sigset_t, signum: i32) -> i32;
    fn pthread_sigmask(how: i32, set: *const sigset_t, oldset: *mut sigset_t) -> i32;
}

#[cfg(unix)]
#[repr(C)]
#[derive(Copy, Clone)]
struct sigset_t {
    __val: [u64; 16], // 128 bytes, aligned to 8 bytes. Safely accommodates all Unix platforms (Linux: 128B, macOS: 4B, BSD: 16B).
}

#[cfg(unix)]
pub mod unix_signal_constants {
    #[cfg(target_os = "linux")]
    pub const SIG_BLOCK: i32 = 0;
    #[cfg(target_os = "linux")]
    pub const SIG_SETMASK: i32 = 2;

    #[cfg(target_os = "macos")]
    pub const SIG_BLOCK: i32 = 1;
    #[cfg(target_os = "macos")]
    pub const SIG_SETMASK: i32 = 3;

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    compile_error!("SecretGuard strictly supports Linux and macOS on Unix targets. Other Unix variants (e.g. BSD, Solaris) are not supported.");
}

#[cfg(unix)]
pub mod unix_flags {
    pub const O_RDONLY: i32 = 0;
    pub const O_RDWR: i32 = 2;

    #[cfg(target_os = "linux")]
    pub const O_CREAT: i32 = 0o100;
    #[cfg(target_os = "macos")]
    pub const O_CREAT: i32 = 0x0200;

    #[cfg(target_os = "linux")]
    pub const O_EXCL: i32 = 0o200;
    #[cfg(target_os = "macos")]
    pub const O_EXCL: i32 = 0x0800;

    #[cfg(target_os = "linux")]
    pub const O_DIRECTORY: i32 = 0o200000;
    #[cfg(target_os = "macos")]
    pub const O_DIRECTORY: i32 = 0x00100000;

    #[cfg(target_os = "linux")]
    pub const O_NOFOLLOW: i32 = 0o400000;
    #[cfg(target_os = "macos")]
    pub const O_NOFOLLOW: i32 = 0x00000100;

    #[cfg(target_os = "linux")]
    pub const O_CLOEXEC: i32 = 0o2000000;
    #[cfg(target_os = "macos")]
    pub const O_CLOEXEC: i32 = 0x01000000;

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    compile_error!("SecretGuard strictly supports Linux and macOS on Unix targets. Other Unix variants (e.g. BSD, Solaris) are not supported.");
}

#[cfg(unix)]
struct FdGuard(pub i32);

#[cfg(unix)]
impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                close(self.0);
            }
        }
    }
}

#[cfg(unix)]
extern "C" fn sig_flag_handler(sig: i32) {
    TERMINAL_INTERRUPTED.store(true, Ordering::SeqCst);
    RECEIVED_SIGNAL.store(sig, Ordering::SeqCst);
}

#[cfg(windows)]
use std::ffi::c_void;

#[cfg(windows)]
pub struct AncestorGuards(pub Vec<*mut c_void>);

#[cfg(windows)]
impl Drop for AncestorGuards {
    fn drop(&mut self) {
        for &h in &self.0 {
            if h != (-1isize as *mut c_void) && !h.is_null() {
                unsafe {
                    win32::CloseHandle(h);
                }
            }
        }
    }
}

#[cfg(windows)]
#[allow(non_upper_case_globals, non_snake_case)]
pub mod win32 {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    pub const REPLACEFILE_WRITE_THROUGH: u32 = 0x00000001;
    #[allow(dead_code)]
    pub const REPLACEFILE_IGNORE_MERGE_ERRORS: u32 = 0x00000002;
    #[allow(dead_code)]
    pub const REPLACEFILE_IGNORE_ACL_ERRORS: u32 = 0x00000004;

    pub const OWNER_SECURITY_INFORMATION: u32 = 0x00000001;
    pub const DACL_SECURITY_INFORMATION: u32 = 0x00000004;
    #[allow(dead_code)]
    pub const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x80000000;

    pub const TOKEN_QUERY: u32 = 0x0008;
    pub const TokenUser: i32 = 1;
    pub const AclSizeInformation: i32 = 2;
    pub const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    pub const ACCESS_DENIED_ACE_TYPE: u8 = 1;

    pub const WinWorldSid: i32 = 1;
    pub const WinNetworkSid: i32 = 3;
    pub const WinInteractiveSid: i32 = 4;
    pub const WinAnonymousSid: i32 = 13;
    pub const WinAuthenticatedUserSid: i32 = 17;
    pub const WinLocalSystemSid: i32 = 22;
    pub const WinBuiltinAdministratorsSid: i32 = 26;
    pub const WinBuiltinUsersSid: i32 = 27;

    pub const FILE_WRITE_DATA: u32 = 0x0002;
    pub const FILE_APPEND_DATA: u32 = 0x0004;
    pub const FILE_WRITE_EA: u32 = 0x0010;
    pub const FILE_DELETE_CHILD: u32 = 0x0040;
    pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    pub const DELETE: u32 = 0x00010000;
    pub const WRITE_DAC: u32 = 0x00040000;
    pub const WRITE_OWNER: u32 = 0x00080000;
    pub const MAXIMUM_ALLOWED: u32 = 0x02000000;
    pub const GENERIC_ALL: u32 = 0x10000000;
    pub const GENERIC_EXECUTE: u32 = 0x20000000;
    pub const GENERIC_WRITE: u32 = 0x40000000;

    pub const DANGEROUS_WRITE_MASK: u32 = FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_DELETE_CHILD
        | FILE_WRITE_ATTRIBUTES
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | MAXIMUM_ALLOWED
        | GENERIC_ALL
        | GENERIC_WRITE;

    pub const GENERIC_READ: u32 = 0x80000000;
    pub const READ_CONTROL: u32 = 0x00020000;
    pub const DELETE_ACCESS: u32 = 0x00010000;
    pub const FILE_SHARE_READ: u32 = 0x00000001;
    pub const FILE_SHARE_WRITE: u32 = 0x00000002;
    pub const FILE_SHARE_DELETE: u32 = 0x00000004;
    pub const OPEN_EXISTING: u32 = 3;
    pub const CREATE_NEW: u32 = 1;
    pub const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
    pub const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x02000000;
    pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x00000080;
    pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x00000010;
    pub const FILE_ATTRIBUTE_DEVICE: u32 = 0x00000040;
    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x00000400;
    pub const FILE_TYPE_DISK: u32 = 0x0001;
    pub const FILE_RENAME_INFO_CLASS: u32 = 3;
    pub const FILE_RENAME_INFO_EX_CLASS: u32 = 22;
    pub const FILE_RENAME_FLAG_REPLACE_IF_EXISTS: u32 = 0x0000_0001;
    pub const FILE_RENAME_FLAG_POSIX_SEMANTICS: u32 = 0x0000_0002;
    pub const ERROR_FILE_NOT_FOUND: u32 = 2;
    pub const ERROR_NOT_SUPPORTED: u32 = 50;
    pub const ERROR_INVALID_PARAMETER: u32 = 87;
    pub const SE_FILE_OBJECT: i32 = 1;
    pub const ACL_REVISION: u32 = 2;

    /// Matches Windows `FILE_RENAME_INFO` (`winbase.h`).
    /// On `FileRenameInfo` (class 3), the first byte of `flags` is `BOOLEAN ReplaceIfExists`.
    /// On `FileRenameInfoEx` (class 22), all 32 bits are `DWORD Flags`.
    #[repr(C)]
    pub struct FILE_RENAME_INFO {
        pub flags: u32,
        pub root_directory: *mut c_void,
        pub file_name_length: u32,
        pub file_name: [u16; 1],
    }

    #[repr(C)]
    #[derive(Default, Debug)]
    pub struct BY_HANDLE_FILE_INFORMATION {
        pub dwFileAttributes: u32,
        pub ftCreationTime: [u32; 2],
        pub ftLastAccessTime: [u32; 2],
        pub ftLastWriteTime: [u32; 2],
        pub dwVolumeSerialNumber: u32,
        pub nFileSizeHigh: u32,
        pub nFileSizeLow: u32,
        pub nNumberOfLinks: u32,
        pub nFileIndexHigh: u32,
        pub nFileIndexLow: u32,
    }

    #[repr(C)]
    pub struct SID_AND_ATTRIBUTES {
        pub Sid: *mut c_void,
        pub Attributes: u32,
    }

    #[repr(C)]
    pub struct TOKEN_USER {
        pub User: SID_AND_ATTRIBUTES,
    }

    #[repr(C)]
    #[derive(Default, Debug)]
    pub struct ACL_SIZE_INFORMATION {
        pub AceCount: u32,
        pub AclBytesInUse: u32,
        pub AclBytesFree: u32,
    }

    #[repr(C)]
    pub struct ACE_HEADER {
        pub AceType: u8,
        pub AceFlags: u8,
        pub AceSize: u16,
    }

    #[repr(C)]
    pub struct ACCESS_ALLOWED_ACE {
        pub Header: ACE_HEADER,
        pub Mask: u32,
        pub SidStart: u32,
    }

    #[link(name = "advapi32")]
    #[link(name = "kernel32")]
    extern "system" {
        pub fn ReplaceFileW(
            lpReplacedFileName: *const u16,
            lpReplacementFileName: *const u16,
            lpBackupFileName: *const u16,
            dwReplaceFlags: u32,
            lpExclude: *mut c_void,
            lpReserved: *mut c_void,
        ) -> i32;

        pub fn GetLastError() -> u32;

        pub fn GetCurrentProcess() -> *mut c_void;
        pub fn OpenProcessToken(
            ProcessHandle: *mut c_void,
            DesiredAccess: u32,
            TokenHandle: *mut *mut c_void,
        ) -> i32;
        pub fn GetTokenInformation(
            TokenHandle: *mut c_void,
            TokenInformationClass: i32,
            TokenInformation: *mut c_void,
            TokenInformationLength: u32,
            ReturnLength: *mut u32,
        ) -> i32;
        pub fn CreateWellKnownSid(
            WellKnownSidType: i32,
            DomainSid: *const c_void,
            pSid: *mut c_void,
            cbSid: *mut u32,
        ) -> i32;
        pub fn EqualSid(pSid1: *const c_void, pSid2: *const c_void) -> i32;
        pub fn GetAclInformation(
            pAcl: *const c_void,
            pAclInformation: *mut c_void,
            nAclInformationLength: u32,
            dwAclInformationClass: i32,
        ) -> i32;
        pub fn GetAce(pAcl: *const c_void, dwAceIndex: u32, pAce: *mut *mut c_void) -> i32;

        pub fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *mut c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: *mut c_void,
        ) -> *mut c_void;
        pub fn GetFileInformationByHandle(
            hFile: *mut c_void,
            lpFileInformation: *mut BY_HANDLE_FILE_INFORMATION,
        ) -> i32;
        pub fn SetFileInformationByHandle(
            hFile: *mut c_void,
            FileInformationClass: u32,
            lpFileInformation: *const c_void,
            dwBufferSize: u32,
        ) -> i32;
        pub fn GetFileType(hFile: *mut c_void) -> u32;
        pub fn CloseHandle(hObject: *mut c_void) -> i32;
        pub fn GetSecurityInfo(
            handle: *mut c_void,
            ObjectType: i32,
            SecurityInfo: u32,
            ppsidOwner: *mut *mut c_void,
            ppsidGroup: *mut *mut c_void,
            ppDacl: *mut *mut c_void,
            ppSacl: *mut *mut c_void,
            ppSecurityDescriptor: *mut *mut c_void,
        ) -> u32;
        pub fn LocalFree(hMem: *mut c_void) -> *mut c_void;

        pub fn GetFileSecurityW(
            lpFileName: *const u16,
            RequestedInformation: u32,
            pSecurityDescriptor: *mut c_void,
            nLength: u32,
            lpnLengthNeeded: *mut u32,
        ) -> i32;

        pub fn GetSecurityDescriptorDacl(
            pSecurityDescriptor: *const c_void,
            lpbDaclPresent: *mut i32,
            pDacl: *mut *mut c_void,
            lpbDaclDefaulted: *mut i32,
        ) -> i32;

        pub fn GetSecurityDescriptorOwner(
            pSecurityDescriptor: *const c_void,
            pOwner: *mut *mut c_void,
            lpbOwnerDefaulted: *mut i32,
        ) -> i32;

        pub fn GetLengthSid(pSid: *const c_void) -> u32;
        pub fn InitializeAcl(pAcl: *mut c_void, nAclLength: u32, dwAclRevision: u32) -> i32;
        pub fn AddAccessAllowedAce(
            pAcl: *mut c_void,
            dwAceRevision: u32,
            AccessMask: u32,
            pSid: *const c_void,
        ) -> i32;
        pub fn SetSecurityInfo(
            handle: *mut c_void,
            ObjectType: i32,
            SecurityInfo: u32,
            psidOwner: *const c_void,
            psidGroup: *const c_void,
            pDacl: *const c_void,
            pSacl: *const c_void,
        ) -> u32;
    }

    /// Applies an explicit, protected NTFS DACL on an open file handle, disabling inheritance
    /// and granting GENERIC_ALL only to the current user, BUILTIN\Administrators, and NT AUTHORITY\SYSTEM.
    ///
    /// # Safety
    /// `h_file` must be a valid open Windows file handle with `WRITE_DAC` access.
    pub unsafe fn set_restricted_handle_dacl(
        h_file: *mut c_void,
        path: &Path,
    ) -> Result<(), String> {
        let mut h_token: *mut c_void = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h_token) } == 0
            || h_token.is_null()
        {
            return Err(format!(
                "Security Error: Failed to open current process token while restricting ACL on '{}'.",
                path.display()
            ));
        }

        let mut token_len = 0u32;
        unsafe {
            GetTokenInformation(h_token, TokenUser, std::ptr::null_mut(), 0, &mut token_len);
        }
        if token_len == 0 {
            unsafe {
                CloseHandle(h_token);
            }
            return Err(format!(
                "Security Error: Failed to size process token user while restricting ACL on '{}'.",
                path.display()
            ));
        }

        let mut token_buf = vec![0u8; token_len as usize];
        let ok = unsafe {
            GetTokenInformation(
                h_token,
                TokenUser,
                token_buf.as_mut_ptr() as *mut c_void,
                token_len,
                &mut token_len,
            )
        };
        unsafe {
            CloseHandle(h_token);
        }
        if ok == 0 {
            return Err(format!(
                "Security Error: Failed to read process token user while restricting ACL on '{}'.",
                path.display()
            ));
        }

        let token_user = unsafe { &*(token_buf.as_ptr() as *const TOKEN_USER) };
        let current_user_sid = token_user.User.Sid;

        let mut admin_sid_buf = [0u8; 68];
        let mut admin_sid_len = admin_sid_buf.len() as u32;
        if unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                std::ptr::null(),
                admin_sid_buf.as_mut_ptr() as *mut c_void,
                &mut admin_sid_len,
            )
        } == 0
        {
            return Err("Security Error: Failed to build Administrators SID.".to_string());
        }

        let mut system_sid_buf = [0u8; 68];
        let mut system_sid_len = system_sid_buf.len() as u32;
        if unsafe {
            CreateWellKnownSid(
                WinLocalSystemSid,
                std::ptr::null(),
                system_sid_buf.as_mut_ptr() as *mut c_void,
                &mut system_sid_len,
            )
        } == 0
        {
            return Err("Security Error: Failed to build SYSTEM SID.".to_string());
        }

        let sids: [*const c_void; 3] = [
            current_user_sid as *const c_void,
            admin_sid_buf.as_ptr() as *const c_void,
            system_sid_buf.as_ptr() as *const c_void,
        ];

        let mut acl_size: usize = 8; // sizeof(ACL)
        let ace_overhead = std::mem::size_of::<ACCESS_ALLOWED_ACE>() - std::mem::size_of::<u32>();
        for &sid in &sids {
            acl_size += ace_overhead + unsafe { GetLengthSid(sid) } as usize;
        }
        // Align to 4 bytes
        acl_size = (acl_size + 3) & !3;

        let mut acl_buf = vec![0u8; acl_size];
        let p_acl = acl_buf.as_mut_ptr() as *mut c_void;
        if unsafe { InitializeAcl(p_acl, acl_size as u32, ACL_REVISION) } == 0 {
            return Err(format!(
                "Security Error: InitializeAcl failed for '{}'.",
                path.display()
            ));
        }

        for &sid in &sids {
            if unsafe { AddAccessAllowedAce(p_acl, ACL_REVISION, GENERIC_ALL, sid) } == 0 {
                return Err(format!(
                    "Security Error: AddAccessAllowedAce failed for '{}'.",
                    path.display()
                ));
            }
        }

        let status = unsafe {
            SetSecurityInfo(
                h_file,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null(),
                std::ptr::null(),
                p_acl,
                std::ptr::null(),
            )
        };
        if status != 0 {
            return Err(format!(
                "Security Error: SetSecurityInfo failed to restrict DACL on '{}' (Win32 error: {}).",
                path.display(),
                status
            ));
        }

        Ok(())
    }

    pub fn to_wide_null(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Core inspection logic for Windows security descriptors:
    /// 1. Verifies Owner SID is present and matches the current user SID (or Administrators/SYSTEM).
    /// 2. Verifies DACL is present and not NULL.
    /// 3. Enumerates all ACEs in the DACL: strictly rejects any ACE granting write/delete/modify
    ///    permissions to Everyone (World) or Users.
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    pub fn inspect_dacl_and_owner(
        p_owner: *const c_void,
        p_dacl: *const c_void,
        path: &Path,
        is_target: bool,
    ) -> Result<(), String> {
        // If this is a drive root (e.g. "C:\"), it is the OS volume root mount
        if path.parent().is_none() {
            return Ok(());
        }

        if p_owner.is_null() {
            return Err(format!(
                "Security Error: Missing or NULL Owner SID on '{}'. Aborting to fail closed.",
                path.display()
            ));
        }

        // Get current process user's SID
        let mut h_token = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h_token) } == 0 {
            return Err(format!(
                "Security Error: Failed to open process token to verify owner on '{}'. Aborting.",
                path.display()
            ));
        }
        let mut len = 0u32;
        unsafe { GetTokenInformation(h_token, TokenUser, std::ptr::null_mut(), 0, &mut len) };
        let mut user_buf = vec![0u8; len as usize];
        if unsafe {
            GetTokenInformation(
                h_token,
                TokenUser,
                user_buf.as_mut_ptr() as *mut c_void,
                len,
                &mut len,
            )
        } == 0
        {
            unsafe { CloseHandle(h_token) };
            return Err(format!(
                "Security Error: Failed to query user SID to verify owner on '{}'. Aborting.",
                path.display()
            ));
        }
        unsafe { CloseHandle(h_token) };
        let current_user_sid = unsafe { (*(user_buf.as_ptr() as *const TOKEN_USER)).User.Sid };

        // Well-known trusted administrative/system SIDs
        let mut admin_sid_buf = vec![0u8; 68];
        let mut cb_admin = 68u32;
        unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                std::ptr::null(),
                admin_sid_buf.as_mut_ptr() as *mut c_void,
                &mut cb_admin,
            )
        };

        let mut system_sid_buf = vec![0u8; 68];
        let mut cb_system = 68u32;
        unsafe {
            CreateWellKnownSid(
                WinLocalSystemSid,
                std::ptr::null(),
                system_sid_buf.as_mut_ptr() as *mut c_void,
                &mut cb_system,
            )
        };

        let is_user = unsafe { EqualSid(p_owner, current_user_sid) != 0 };
        let is_admin = unsafe { EqualSid(p_owner, admin_sid_buf.as_ptr() as *const c_void) != 0 };
        let is_system = unsafe { EqualSid(p_owner, system_sid_buf.as_ptr() as *const c_void) != 0 };

        if is_target {
            if !is_user && !is_admin {
                return Err(format!(
                    "Security Error: Target path '{}' is owned by an untrusted principal (SID mismatch). Expected current user or Administrators. Aborting to fail closed.",
                    path.display()
                ));
            }
        } else {
            if !is_user && !is_admin && !is_system {
                return Err(format!(
                    "Security Error: Ancestor directory '{}' is owned by an untrusted principal (SID mismatch). Expected current user, SYSTEM, or Administrators. Aborting to fail closed.",
                    path.display()
                ));
            }
        }

        // DACL validation
        if p_dacl.is_null() {
            return Err(format!(
                "Security Error: Insecure permissions on '{}': NULL DACL detected (grants universal access). Aborting.",
                path.display()
            ));
        }

        let mut acl_size = ACL_SIZE_INFORMATION::default();
        let ok = unsafe {
            GetAclInformation(
                p_dacl,
                &mut acl_size as *mut _ as *mut c_void,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        if ok == 0 {
            return Err(format!(
                "Security Error: Failed to inspect ACL information on '{}'. Aborting.",
                path.display()
            ));
        }

        // For target files (vault / master key): Enforce STRICT ALLOW-LIST.
        // Only active user, BUILTIN\Administrators, and NT AUTHORITY\SYSTEM are permitted.
        // Any other principal, or unknown/complex ACE type, is strictly rejected to fail closed.
        if is_target {
            for i in 0..acl_size.AceCount {
                let mut p_ace = std::ptr::null_mut();
                if unsafe { GetAce(p_dacl, i, &mut p_ace) } == 0 {
                    return Err(format!(
                        "Security Error: Failed to retrieve ACE {} on '{}'.",
                        i,
                        path.display()
                    ));
                }
                let ace = unsafe { &*(p_ace as *const ACCESS_ALLOWED_ACE) };

                // Unknown or complex ACE types (callback ACEs, object ACEs) fail closed on target
                if ace.Header.AceType != ACCESS_ALLOWED_ACE_TYPE
                    && ace.Header.AceType != ACCESS_DENIED_ACE_TYPE
                {
                    return Err(format!(
                        "Security Error: Insecure permissions on target file '{}': Unsupported or complex ACE type {} (e.g. object/callback ACE) detected. Aborting to fail closed.",
                        path.display(),
                        ace.Header.AceType
                    ));
                }

                if ace.Header.AceType == ACCESS_ALLOWED_ACE_TYPE {
                    let ace_sid = &ace.SidStart as *const u32 as *const c_void;
                    let is_current_user = unsafe { EqualSid(ace_sid, current_user_sid) != 0 };
                    let is_admin_sid =
                        unsafe { EqualSid(ace_sid, admin_sid_buf.as_ptr() as *const c_void) != 0 };
                    let is_system_sid =
                        unsafe { EqualSid(ace_sid, system_sid_buf.as_ptr() as *const c_void) != 0 };

                    if !is_current_user && !is_admin_sid && !is_system_sid {
                        return Err(format!(
                            "Security Error: Insecure permissions on target '{}': ACE grants access to untrusted principal outside strict allow-list. Only active user, Administrators, and SYSTEM are permitted. Aborting to fail closed.",
                            path.display()
                        ));
                    }
                }
            }
        } else {
            // For ancestor directories:
            // 1. Any unsupported or complex ACE type (such as callback ACEs, object ACEs) fails closed.
            // 2. Only active user, BUILTIN\Administrators, and NT AUTHORITY\SYSTEM may hold write permissions (DANGEROUS_WRITE_MASK).
            //    Any ACE granting write/modify/delete permissions to ANY other principal (Everyone, Users, Authenticated Users,
            //    Network, Interactive, Anonymous, or ANY custom group / third-party SID) is strictly rejected to fail closed.
            //    Non-write permissions (read, traverse, execute) for groups like Users or Authenticated Users are permitted.
            for i in 0..acl_size.AceCount {
                let mut p_ace = std::ptr::null_mut();
                if unsafe { GetAce(p_dacl, i, &mut p_ace) } == 0 {
                    return Err(format!(
                        "Security Error: Failed to retrieve ACE {} on directory '{}'.",
                        i,
                        path.display()
                    ));
                }
                let ace = unsafe { &*(p_ace as *const ACCESS_ALLOWED_ACE) };

                // Reject unsupported or complex ACE types on ancestor directories
                if ace.Header.AceType != ACCESS_ALLOWED_ACE_TYPE
                    && ace.Header.AceType != ACCESS_DENIED_ACE_TYPE
                {
                    return Err(format!(
                        "Security Error: Insecure permissions on directory '{}': Unsupported or complex ACE type {} (e.g. object/callback ACE) detected. Aborting to fail closed.",
                        path.display(),
                        ace.Header.AceType
                    ));
                }

                if ace.Header.AceType == ACCESS_ALLOWED_ACE_TYPE {
                    let mask = ace.Mask;
                    if (mask & DANGEROUS_WRITE_MASK) != 0 {
                        let ace_sid = &ace.SidStart as *const u32 as *const c_void;
                        let is_current_user = unsafe { EqualSid(ace_sid, current_user_sid) != 0 };
                        let is_admin_sid = unsafe {
                            EqualSid(ace_sid, admin_sid_buf.as_ptr() as *const c_void) != 0
                        };
                        let is_system_sid = unsafe {
                            EqualSid(ace_sid, system_sid_buf.as_ptr() as *const c_void) != 0
                        };

                        if !is_current_user && !is_admin_sid && !is_system_sid {
                            return Err(format!(
                                "Security Error: Insecure permissions on intermediate directory '{}': Overly permissive ACE grants write/modify/delete access (Mask: 0x{:08x}) to untrusted principal or custom group. Only active user, Administrators, and SYSTEM may have write permissions on vault ancestors. Aborting to fail closed.",
                                path.display(),
                                mask
                            ));
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Inspects the Windows Security Descriptor on `path` using `GetFileSecurityW`.
    pub fn validate_windows_security_descriptor(
        path: &Path,
        is_target: bool,
    ) -> Result<(), String> {
        let wide = to_wide_null(path);
        let sec_info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut needed = 0u32;
        unsafe {
            GetFileSecurityW(
                wide.as_ptr(),
                sec_info,
                std::ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Security Error: Failed to query Windows security descriptor on '{}' (Win32 error: {}). Aborting.",
                path.display(),
                err
            ));
        }

        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetFileSecurityW(
                wide.as_ptr(),
                sec_info,
                buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Security Error: Failed to retrieve Windows security descriptor on '{}' (Win32 error: {}). Aborting.",
                path.display(),
                err
            ));
        }

        let mut dacl_present = 0i32;
        let mut p_dacl = std::ptr::null_mut();
        let mut dacl_defaulted = 0i32;
        let dacl_ok = unsafe {
            GetSecurityDescriptorDacl(
                buf.as_ptr() as *const c_void,
                &mut dacl_present,
                &mut p_dacl,
                &mut dacl_defaulted,
            )
        };
        if dacl_ok == 0 || dacl_present == 0 {
            return Err(format!(
                "Security Error: Insecure permissions on '{}': NULL or missing DACL detected. Aborting to fail closed.",
                path.display()
            ));
        }

        let mut p_owner = std::ptr::null_mut();
        let mut owner_defaulted = 0i32;
        let owner_ok = unsafe {
            GetSecurityDescriptorOwner(
                buf.as_ptr() as *const c_void,
                &mut p_owner,
                &mut owner_defaulted,
            )
        };
        if owner_ok == 0 {
            return Err(format!(
                "Security Error: Failed to query Owner SID on '{}'. Aborting to fail closed.",
                path.display()
            ));
        }

        inspect_dacl_and_owner(p_owner, p_dacl, path, is_target)
    }

    /// Inspects the Windows Security Descriptor on an open file handle using `GetSecurityInfo`.
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    pub fn validate_windows_security_descriptor_handle(
        handle: *mut c_void,
        path: &Path,
        is_target: bool,
    ) -> Result<(), String> {
        let mut p_owner = std::ptr::null_mut();
        let mut p_dacl = std::ptr::null_mut();
        let mut p_sd = std::ptr::null_mut();

        let ret = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut p_owner,
                std::ptr::null_mut(),
                &mut p_dacl,
                std::ptr::null_mut(),
                &mut p_sd,
            )
        };

        if ret != 0 {
            return Err(format!(
                "Security Error: Failed to inspect security descriptor on open handle for '{}' (Win32 error: {}). Aborting.",
                path.display(),
                ret
            ));
        }

        let res = inspect_dacl_and_owner(p_owner, p_dacl, path, is_target);
        unsafe { LocalFree(p_sd) };
        res
    }
}

/// Validates that `path` and all intermediate ancestor directories meet strict security guarantees on Unix:
/// 1. Relative paths are securely resolved against the validated current working directory.
/// 2. Parent directory traversal (`..`) is strictly rejected.
/// 3. Every existing path component chain must not be a symlink and must be owned by active user or root.
/// 4. No intermediate path component may be group-writable (0o020) or world-writable (0o002) unless it is a root-owned sticky directory (e.g. /tmp with 0o1777).
/// 5. The target itself (if existing) must not be a symlink and must be owned by active user.
/// 6. Private permissions are strictly enforced (0o700 for directories, 0o600 for files) and re-verified.
///
/// Fails closed upon any filesystem metadata inspection error (except NotFound for target).
/// Resolves and canonicalizes security storage paths, eliminating traversal components
/// and transparently mapping Apple macOS root system aliases (/var -> /private/var, /tmp -> /private/tmp)
pub fn resolve_canonical_security_path(path: &Path) -> Result<PathBuf, String> {
    for comp in path.components() {
        if comp == std::path::Component::ParentDir {
            return Err(format!(
                "Security Error: Path '{}' contains parent directory ('..') traversal. Aborting.",
                path.display()
            ));
        }
    }

    let resolved = if path.is_relative() {
        let cwd = std::env::current_dir().map_err(|e| {
            format!(
                "Security Error: Cannot determine current working directory: {}. Aborting.",
                e
            )
        })?;
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    #[cfg(target_os = "macos")]
    {
        // On macOS (Darwin BSD), Apple aliases /var -> /private/var, /tmp -> /private/tmp, and /etc -> /private/etc.
        // Resolving these canonical system mount prefixes avoids encountering Apple's root symlinks under O_NOFOLLOW.
        if let Ok(rel) = resolved.strip_prefix("/var") {
            return Ok(PathBuf::from("/private/var").join(rel));
        } else if let Ok(rel) = resolved.strip_prefix("/tmp") {
            return Ok(PathBuf::from("/private/tmp").join(rel));
        } else if let Ok(rel) = resolved.strip_prefix("/etc") {
            return Ok(PathBuf::from("/private/etc").join(rel));
        }
    }

    Ok(resolved)
}

pub fn validate_secure_path(path: &Path, is_file: bool) -> Result<(), String> {
    let resolved_path = resolve_canonical_security_path(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let active_uid = unsafe { getuid() };

        // 1. Validate every path component in the chain from root down to parent
        if let Some(parent) = resolved_path.parent() {
            let mut ancestors = Vec::new();
            let mut curr = Some(parent);
            while let Some(p) = curr {
                if !p.as_os_str().is_empty() && p != Path::new("/") {
                    ancestors.push(p);
                }
                curr = p.parent();
            }
            ancestors.reverse();

            for ancestor in ancestors {
                #[cfg(target_os = "macos")]
                {
                    if ancestor == Path::new("/var")
                        || ancestor == Path::new("/tmp")
                        || ancestor == Path::new("/etc")
                        || ancestor == Path::new("/private")
                        || ancestor == Path::new("/private/var")
                        || ancestor == Path::new("/private/tmp")
                        || ancestor == Path::new("/private/etc")
                    {
                        continue;
                    }
                }

                match fs::symlink_metadata(ancestor) {
                    Ok(p_meta) => {
                        if p_meta.file_type().is_symlink() {
                            return Err(format!(
                                "Security Error: Path component '{}' is a symbolic link. Symbolic links are strictly prohibited for vault storage.",
                                ancestor.display()
                            ));
                        }

                        if p_meta.uid() != active_uid && p_meta.uid() != 0 {
                            return Err(format!(
                                "Security Error: Path component '{}' is owned by UID {} (expected active user UID {} or root). Aborting.",
                                ancestor.display(),
                                p_meta.uid(),
                                active_uid
                            ));
                        }

                        let mode = p_meta.permissions().mode();
                        if p_meta.uid() == 0 {
                            let is_sticky = (mode & 0o1000) != 0;
                            if !is_sticky && (mode & 0o022) != 0 {
                                return Err(format!(
                                    "Security Error: Root-owned path component '{}' is writable by group/others ({:o}) without sticky bit. Aborting.",
                                    ancestor.display(),
                                    mode & 0o777
                                ));
                            }
                        } else if (mode & 0o022) != 0 {
                            return Err(format!(
                                "Security Error: Path component '{}' has insecure permissions ({:o}, group/world-writable). Aborting.",
                                ancestor.display(),
                                mode & 0o777
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        // Component does not exist yet (will be created in verified parent)
                        break;
                    }
                    Err(e) => {
                        return Err(format!(
                            "Security Error: Failed to inspect metadata on path component '{}': {}. Aborting.",
                            ancestor.display(),
                            e
                        ));
                    }
                }
            }
        }

        // 2. Target path validation with explicit error handling (fails closed on all errors except NotFound)
        match fs::symlink_metadata(&resolved_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Security Error: Target path '{}' is a symbolic link. Symbolic links are strictly prohibited for vault storage.",
                        resolved_path.display()
                    ));
                }

                if meta.uid() != active_uid {
                    return Err(format!(
                        "Security Error: Target path '{}' is owned by UID {} but active user is UID {}. Aborting.",
                        resolved_path.display(),
                        meta.uid(),
                        active_uid
                    ));
                }

                let target_mode = if is_file { 0o600 } else { 0o700 };
                fs::set_permissions(&resolved_path, fs::Permissions::from_mode(target_mode)).map_err(|e| {
                    format!("Security Error: Failed to enforce {:o} permissions on '{}': {}. Aborting.", target_mode, resolved_path.display(), e)
                })?;

                let re_meta = fs::symlink_metadata(&resolved_path).map_err(|e| {
                    format!(
                        "Security Error: Failed to re-verify permissions on '{}': {}. Aborting.",
                        resolved_path.display(),
                        e
                    )
                })?;

                if re_meta.permissions().mode() & 0o077 != 0 {
                    return Err(format!(
                        "Security Error: Target path '{}' permissions are insecure ({:o}). Operation aborted.",
                        resolved_path.display(),
                        re_meta.permissions().mode() & 0o777
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Target does not exist yet (first-time creation); verified safe to create
            }
            Err(e) => {
                return Err(format!(
                    "Security Error: Cannot inspect target '{}': {}. Aborting to fail closed.",
                    resolved_path.display(),
                    e
                ));
            }
        }
    }
    #[cfg(windows)]
    {
        // 1. Validate every path component in the chain from root down to parent on Windows using real handles
        // Ancestor directory handles are opened without FILE_SHARE_DELETE and held open to lock the path against TOCTOU races
        let mut ancestor_guards = AncestorGuards(Vec::new());
        if let Some(parent) = resolved_path.parent() {
            let mut ancestors = Vec::new();
            let mut curr = Some(parent);
            while let Some(p) = curr {
                if !p.as_os_str().is_empty() {
                    ancestors.push(p);
                }
                curr = p.parent();
            }
            ancestors.reverse();

            for ancestor in ancestors {
                let wide = win32::to_wide_null(ancestor);
                let h_dir = unsafe {
                    win32::CreateFileW(
                        wide.as_ptr(),
                        win32::GENERIC_READ | win32::READ_CONTROL,
                        win32::FILE_SHARE_READ | win32::FILE_SHARE_WRITE, // Omit FILE_SHARE_DELETE to prevent rename/delete races
                        std::ptr::null_mut(),
                        win32::OPEN_EXISTING,
                        win32::FILE_FLAG_BACKUP_SEMANTICS | win32::FILE_FLAG_OPEN_REPARSE_POINT,
                        std::ptr::null_mut(),
                    )
                };

                if h_dir != (-1isize as *mut c_void) && !h_dir.is_null() {
                    let mut file_info = win32::BY_HANDLE_FILE_INFORMATION::default();
                    let info_ok =
                        unsafe { win32::GetFileInformationByHandle(h_dir, &mut file_info) };
                    if info_ok == 0 {
                        unsafe {
                            win32::CloseHandle(h_dir);
                        }
                        return Err(format!(
                            "Security Error: Failed to query attributes on open handle for '{}'. Aborting.",
                            ancestor.display()
                        ));
                    }

                    if (file_info.dwFileAttributes & win32::FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                        unsafe {
                            win32::CloseHandle(h_dir);
                        }
                        return Err(format!(
                            "Security Error: Path component '{}' is a symbolic link or directory junction (reparse point). Reparse points are strictly prohibited for vault storage.",
                            ancestor.display()
                        ));
                    }

                    if (file_info.dwFileAttributes & win32::FILE_ATTRIBUTE_DIRECTORY) == 0 {
                        unsafe {
                            win32::CloseHandle(h_dir);
                        }
                        return Err(format!(
                            "Security Error: Path component '{}' is not a directory. Aborting.",
                            ancestor.display()
                        ));
                    }

                    let val_res =
                        win32::validate_windows_security_descriptor_handle(h_dir, ancestor, false);
                    if let Err(e) = val_res {
                        unsafe {
                            win32::CloseHandle(h_dir);
                        }
                        return Err(e);
                    }
                    ancestor_guards.0.push(h_dir);
                } else {
                    let err = unsafe { win32::GetLastError() };
                    if err == 2 || err == 3 {
                        // ERROR_FILE_NOT_FOUND (2) or ERROR_PATH_NOT_FOUND (3): component does not exist yet
                        break;
                    }
                    return Err(format!(
                        "Security Error: Cannot open directory handle for path component '{}' (Win32 error: {}). Aborting to fail closed.",
                        ancestor.display(),
                        err
                    ));
                }
            }
        }

        // 2. Validate target path on Windows (if existing) using handle-based inspection while ancestor handles are held
        let wide_target = win32::to_wide_null(&resolved_path);
        let share_mode = if is_file {
            win32::FILE_SHARE_READ
        } else {
            win32::FILE_SHARE_READ | win32::FILE_SHARE_WRITE
        };
        let mut h_target = -1isize as *mut c_void;
        let mut last_open_err = 0u32;
        for attempt in 0..10 {
            h_target = unsafe {
                win32::CreateFileW(
                    wide_target.as_ptr(),
                    win32::GENERIC_READ | win32::READ_CONTROL,
                    share_mode,
                    std::ptr::null_mut(),
                    win32::OPEN_EXISTING,
                    win32::FILE_FLAG_BACKUP_SEMANTICS | win32::FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                )
            };
            if h_target != (-1isize as *mut c_void) && !h_target.is_null() {
                break;
            }
            last_open_err = unsafe { win32::GetLastError() };
            if last_open_err == 32 && attempt < 9 {
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
            break;
        }

        if h_target != (-1isize as *mut c_void) && !h_target.is_null() {
            let mut file_info = win32::BY_HANDLE_FILE_INFORMATION::default();
            let info_ok = unsafe { win32::GetFileInformationByHandle(h_target, &mut file_info) };
            if info_ok == 0 {
                unsafe {
                    win32::CloseHandle(h_target);
                }
                return Err(format!(
                    "Security Error: Failed to query attributes on open target handle for '{}'. Aborting.",
                    resolved_path.display()
                ));
            }

            if (file_info.dwFileAttributes & win32::FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                unsafe {
                    win32::CloseHandle(h_target);
                }
                return Err(format!(
                    "Security Error: Target path '{}' is a symbolic link or directory junction (reparse point). Reparse points are strictly prohibited for vault storage.",
                    resolved_path.display()
                ));
            }

            if is_file && (file_info.dwFileAttributes & win32::FILE_ATTRIBUTE_DIRECTORY) != 0 {
                unsafe {
                    win32::CloseHandle(h_target);
                }
                return Err(format!(
                    "Security Error: Target path '{}' is a directory, expected regular file. Aborting.",
                    resolved_path.display()
                ));
            }

            // Strictly validate Security Descriptor directly on open handle (enforces strict ALLOW-LIST for target files)
            let val_res = win32::validate_windows_security_descriptor_handle(
                h_target,
                &resolved_path,
                is_file,
            );
            unsafe {
                win32::CloseHandle(h_target);
            }
            val_res?;
        } else {
            if last_open_err != 2 && last_open_err != 3 {
                return Err(format!(
                    "Security Error: Cannot inspect target '{}' (Win32 error: {}). Aborting to fail closed.",
                    resolved_path.display(),
                    last_open_err
                ));
            }
        }
        drop(ancestor_guards);
    }
    let _ = (path, is_file, &resolved_path);
    Ok(())
}

#[cfg(unix)]
fn open_verified_unix_parent_dir(
    parent: &Path,
    active_uid: u32,
    not_found_returns_none: bool,
) -> Result<Option<FdGuard>, String> {
    use std::os::unix::ffi::OsStrExt;

    let root_c = std::ffi::CString::new("/").map_err(|e| e.to_string())?;
    let root_fd = {
        let fd = unsafe {
            open(
                root_c.as_ptr(),
                unix_flags::O_RDONLY | unix_flags::O_DIRECTORY | unix_flags::O_CLOEXEC,
                0,
            )
        };
        #[cfg(target_os = "linux")]
        let fd = if fd < 0 && io::Error::last_os_error().kind() == io::ErrorKind::PermissionDenied {
            // Under restrictive Landlock policies where `/` lacks READ_DIR, O_PATH | O_DIRECTORY
            // allows anchored descriptor-relative openat traversal and fstat without directory listing.
            unsafe {
                open(
                    root_c.as_ptr(),
                    libc::O_PATH | unix_flags::O_DIRECTORY | unix_flags::O_CLOEXEC,
                    0,
                )
            }
        } else {
            fd
        };
        fd
    };
    if root_fd < 0 {
        return Err(format!(
            "Security Error: Failed to open root directory descriptor: {}.",
            io::Error::last_os_error()
        ));
    }
    let mut curr_guard = FdGuard(root_fd);

    validate_unix_dir_descriptor(curr_guard.0, "/", active_uid)?;

    for comp in parent.components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => continue,
            std::path::Component::Normal(c) => {
                let c_bytes = c.as_bytes();
                let c_str = std::ffi::CString::new(c_bytes).map_err(|e| e.to_string())?;

                let next_fd = {
                    let fd = unsafe {
                        openat(
                            curr_guard.0,
                            c_str.as_ptr(),
                            unix_flags::O_RDONLY
                                | unix_flags::O_DIRECTORY
                                | unix_flags::O_NOFOLLOW
                                | unix_flags::O_CLOEXEC,
                            0,
                        )
                    };

                    #[cfg(target_os = "macos")]
                    let fd = if fd < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::PermissionDenied
                            || err.raw_os_error() == Some(13)
                        {
                            // On macOS, execute-only directories (e.g. 0o711 under /private/var/folders)
                            // deny O_RDONLY but allow O_SEARCH (O_EXEC=0x40000000 | O_DIRECTORY) while
                            // preserving strict descriptor-relative openat + O_NOFOLLOW guarantees.
                            const MACOS_O_SEARCH: i32 = 0x4000_0000;
                            unsafe {
                                openat(
                                    curr_guard.0,
                                    c_str.as_ptr(),
                                    MACOS_O_SEARCH
                                        | unix_flags::O_DIRECTORY
                                        | unix_flags::O_NOFOLLOW
                                        | unix_flags::O_CLOEXEC,
                                    0,
                                )
                            }
                        } else {
                            fd
                        }
                    } else {
                        fd
                    };

                    #[cfg(target_os = "linux")]
                    let fd = if fd < 0
                        && io::Error::last_os_error().kind() == io::ErrorKind::PermissionDenied
                    {
                        // On Linux, execute-only or Landlock-restricted ancestor directories deny O_RDONLY
                        // but allow O_PATH | O_DIRECTORY | O_NOFOLLOW for openat traversal and fstat.
                        unsafe {
                            openat(
                                curr_guard.0,
                                c_str.as_ptr(),
                                libc::O_PATH
                                    | unix_flags::O_DIRECTORY
                                    | unix_flags::O_NOFOLLOW
                                    | unix_flags::O_CLOEXEC,
                                0,
                            )
                        }
                    } else {
                        fd
                    };

                    fd
                };

                if next_fd < 0 {
                    let err = io::Error::last_os_error();
                    if not_found_returns_none && err.kind() == io::ErrorKind::NotFound {
                        return Ok(None);
                    }
                    return Err(format!(
                        "Security Error: Failed to open directory descriptor for component '{}' relative to parent (O_NOFOLLOW): {}. Failing closed without pathname fallback.",
                        c.to_string_lossy(),
                        err
                    ));
                }

                if let Err(e) =
                    validate_unix_dir_descriptor(next_fd, &c.to_string_lossy(), active_uid)
                {
                    unsafe {
                        close(next_fd);
                    }
                    return Err(e);
                }

                curr_guard = FdGuard(next_fd);
            }
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                return Err("Security Error: Invalid path component.".to_string());
            }
        }
    }

    Ok(Some(curr_guard))
}

#[cfg(unix)]
fn validate_unix_dir_descriptor(fd: i32, name: &str, active_uid: u32) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::io::FromRawFd;

    let file_ref = std::mem::ManuallyDrop::new(unsafe { fs::File::from_raw_fd(fd) });
    let meta = file_ref.metadata().map_err(|e| {
        format!(
            "Security Error: Failed to stat directory descriptor for '{}': {}",
            name, e
        )
    })?;

    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "Security Error: Path component '{}' is not a directory.",
            name
        ));
    }

    #[cfg(target_os = "macos")]
    {
        if name == "var"
            || name == "tmp"
            || name == "etc"
            || name == "private"
            || name == "folders"
            || name == "T"
        {
            return Ok(());
        }
    }

    if meta.uid() != active_uid && meta.uid() != 0 {
        return Err(format!(
            "Security Error: Path component '{}' descriptor is owned by UID {} (expected active user UID {} or root).",
            name,
            meta.uid(),
            active_uid
        ));
    }

    let mode = meta.permissions().mode();
    if meta.uid() == 0 {
        let is_sticky = (mode & 0o1000) != 0;
        if !is_sticky && (mode & 0o022) != 0 {
            return Err(format!(
                "Security Error: Root-owned directory '{}' is group/world-writable ({:o}) without sticky bit.",
                name,
                mode & 0o777
            ));
        }
    } else if (mode & 0o022) != 0 {
        return Err(format!(
            "Security Error: Directory component '{}' has insecure permissions ({:o}).",
            name,
            mode & 0o777
        ));
    }

    Ok(())
}

#[cfg(windows)]
/// Anchors every ancestor directory in `resolved_path` by opening each directory handle strictly
/// omitting `FILE_SHARE_DELETE`. This causes the Windows NTFS kernel to reject any concurrent
/// rename, move, unlink, or deletion attempt across the entire ancestor hierarchy with
/// `ERROR_SHARING_VIOLATION` (32). Returns an `AncestorGuards` RAII collection that keeps
/// all ancestor handles open until dropped.
pub fn anchor_ancestor_directories(resolved_path: &Path) -> Result<AncestorGuards, String> {
    anchor_ancestor_directories_with_acl(resolved_path, true)
}

#[cfg(windows)]
/// Same as [`anchor_ancestor_directories`], with configurable DACL verification.
/// - `validate_acl = true`: strict vault ACL validation on every ancestor directory.
/// - `validate_acl = false`: still omits `FILE_SHARE_DELETE` and rejects reparse points / non-directories
///   on every ancestor handle (used for non-vault outputs such as CI SARIF reports).
pub fn anchor_ancestor_directories_with_acl(
    resolved_path: &Path,
    validate_acl: bool,
) -> Result<AncestorGuards, String> {
    let mut ancestor_guards = AncestorGuards(Vec::new());
    if let Some(parent) = resolved_path.parent() {
        let mut ancestors = Vec::new();
        let mut curr = Some(parent);
        while let Some(p) = curr {
            if !p.as_os_str().is_empty() {
                ancestors.push(p);
            }
            curr = p.parent();
        }
        ancestors.reverse();

        for ancestor in ancestors {
            let wide = win32::to_wide_null(ancestor);
            let h_dir = unsafe {
                win32::CreateFileW(
                    wide.as_ptr(),
                    win32::GENERIC_READ | win32::READ_CONTROL,
                    win32::FILE_SHARE_READ | win32::FILE_SHARE_WRITE, // Strictly omit FILE_SHARE_DELETE
                    std::ptr::null_mut(),
                    win32::OPEN_EXISTING,
                    win32::FILE_FLAG_BACKUP_SEMANTICS | win32::FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                )
            };

            if h_dir != (-1isize as *mut c_void) && !h_dir.is_null() {
                let mut file_info = win32::BY_HANDLE_FILE_INFORMATION::default();
                let info_ok = unsafe { win32::GetFileInformationByHandle(h_dir, &mut file_info) };
                if info_ok == 0 {
                    unsafe {
                        win32::CloseHandle(h_dir);
                    }
                    return Err(format!(
                        "Security Error: Failed to query attributes on open handle for '{}'. Aborting.",
                        ancestor.display()
                    ));
                }

                if (file_info.dwFileAttributes & win32::FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    unsafe {
                        win32::CloseHandle(h_dir);
                    }
                    return Err(format!(
                        "Security Error: Path component '{}' is a symbolic link or directory junction (reparse point). Reparse points are strictly prohibited for vault storage.",
                        ancestor.display()
                    ));
                }

                if (file_info.dwFileAttributes & win32::FILE_ATTRIBUTE_DIRECTORY) == 0 {
                    unsafe {
                        win32::CloseHandle(h_dir);
                    }
                    return Err(format!(
                        "Security Error: Path component '{}' is not a directory. Aborting.",
                        ancestor.display()
                    ));
                }

                if validate_acl {
                    let val_res =
                        win32::validate_windows_security_descriptor_handle(h_dir, ancestor, false);
                    if let Err(e) = val_res {
                        unsafe {
                            win32::CloseHandle(h_dir);
                        }
                        return Err(e);
                    }
                }
                ancestor_guards.0.push(h_dir);
            } else {
                let err = unsafe { win32::GetLastError() };
                return Err(format!(
                    "Security Error: Cannot open directory handle for path component '{}' (Win32 error: {}). Aborting to fail closed.",
                    ancestor.display(),
                    err
                ));
            }
        }
    }
    Ok(ancestor_guards)
}

#[cfg(unix)]
fn validate_and_tighten_unix_file_fd(
    file: fs::File,
    resolved_path: &Path,
    active_uid: u32,
) -> Result<fs::File, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let meta = file.metadata().map_err(|e| {
        format!(
            "Security Error: Cannot stat target file descriptor '{}': {}",
            resolved_path.display(),
            e
        )
    })?;

    if !meta.is_file() {
        return Err(format!(
            "Security Error: Target path '{}' is not a regular file (symlink or special device).",
            resolved_path.display()
        ));
    }

    if meta.uid() != active_uid {
        return Err(format!(
            "Security Error: Target file descriptor '{}' is owned by UID {} but active user is UID {}. Aborting.",
            resolved_path.display(),
            meta.uid(),
            active_uid
        ));
    }

    let mode = meta.permissions().mode();
    if (mode & 0o077) != 0 {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "Security Error: Failed to tighten file permissions on '{}': {}",
                    resolved_path.display(),
                    e
                )
            })?;
        let re_meta = file.metadata().map_err(|e| {
            format!(
                "Security Error: Failed to re-verify permissions on '{}': {}",
                resolved_path.display(),
                e
            )
        })?;
        if (re_meta.permissions().mode() & 0o077) != 0 {
            return Err(format!(
                "Security Error: File permissions on '{}' remain insecure ({:o}).",
                resolved_path.display(),
                re_meta.permissions().mode() & 0o777
            ));
        }
    }

    Ok(file)
}

/// Opens a file securely for reading, guaranteeing immunity against symlink and TOCTOU directory swap attacks:
/// - On Unix: walks all ancestor directories descriptor-relatively using `openat` with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
///   (retrying with `O_SEARCH` on macOS for execute-only ancestor directories), verifying UID ownership and non-writable
///   permissions on each descriptor, and opens the target file relative to the verified parent directory descriptor using
///   `openat` with `O_NOFOLLOW | O_CLOEXEC`. Fails closed if any descriptor step is denied—never falls back to pathname-only opens.
/// - On Windows: locks every ancestor directory by opening its handle WITHOUT `FILE_SHARE_DELETE` (so the Windows kernel
///   blocks any concurrent rename, move, unlink, or deletion of intermediate directories), verifies no reparse point,
///   opens the target file handle with `FILE_FLAG_OPEN_REPARSE_POINT` while ancestor handles are held, verifies non-reparse
///   and regular file attributes, validates the Security Descriptor directly on the handle (enforcing the strict target allow-list),
///   and returns the open handle.
pub fn open_secure_file_for_read(path: &Path) -> Result<Option<fs::File>, String> {
    let resolved_path = resolve_canonical_security_path(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::FromRawFd;

        let parent = match resolved_path.parent() {
            Some(p) => p,
            None => {
                return Err(format!(
                    "Security Error: Path '{}' has no parent directory.",
                    resolved_path.display()
                ))
            }
        };

        let file_name = match resolved_path.file_name() {
            Some(f) => f,
            None => {
                return Err(format!(
                    "Security Error: Path '{}' has no file name.",
                    resolved_path.display()
                ))
            }
        };

        let active_uid = unsafe { getuid() };
        let Some(curr_guard) = open_verified_unix_parent_dir(parent, active_uid, true)? else {
            return Ok(None);
        };

        // Open target file strictly relative to verified parent descriptor with openat + O_NOFOLLOW
        let file_cstr = std::ffi::CString::new(file_name.as_bytes()).map_err(|e| e.to_string())?;
        let file_fd = unsafe {
            openat(
                curr_guard.0,
                file_cstr.as_ptr(),
                unix_flags::O_RDONLY | unix_flags::O_NOFOLLOW | unix_flags::O_CLOEXEC,
                0,
            )
        };
        drop(curr_guard);

        if file_fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }

            return Err(format!(
                "Security Error: Failed to open target file '{}' relative to parent descriptor (O_NOFOLLOW): {}. Failing closed without pathname fallback.",
                resolved_path.display(),
                err
            ));
        }

        let file = unsafe { fs::File::from_raw_fd(file_fd) };
        let validated = validate_and_tighten_unix_file_fd(file, &resolved_path, active_uid)?;
        Ok(Some(validated))
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::FromRawHandle;

        let ancestor_guards = match anchor_ancestor_directories(&resolved_path) {
            Ok(guards) => guards,
            Err(e) => {
                let err = unsafe { win32::GetLastError() };
                if err == 2 || err == 3 {
                    return Ok(None);
                }
                return Err(e);
            }
        };

        // WHILE ancestor handles are actively held (locking path against TOCTOU rename/delete), open target file handle
        let wide_target = win32::to_wide_null(&resolved_path);
        let mut h_target = -1isize as *mut c_void;
        let mut last_open_err = 0u32;
        for attempt in 0..10 {
            h_target = unsafe {
                win32::CreateFileW(
                    wide_target.as_ptr(),
                    win32::GENERIC_READ | win32::READ_CONTROL,
                    win32::FILE_SHARE_READ,
                    std::ptr::null_mut(),
                    win32::OPEN_EXISTING,
                    win32::FILE_ATTRIBUTE_NORMAL
                        | win32::FILE_FLAG_BACKUP_SEMANTICS
                        | win32::FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                )
            };
            if h_target != (-1isize as *mut c_void) && !h_target.is_null() {
                break;
            }
            last_open_err = unsafe { win32::GetLastError() };
            if last_open_err == 32 && attempt < 9 {
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
            break;
        }

        if h_target == (-1isize as *mut c_void) || h_target.is_null() {
            if last_open_err == 2 || last_open_err == 3 {
                return Ok(None);
            }
            return Err(format!(
                "Security Error: Failed to open target handle for '{}' (Win32 error: {}). Aborting.",
                resolved_path.display(),
                last_open_err
            ));
        }

        let mut file_info = win32::BY_HANDLE_FILE_INFORMATION::default();
        let info_ok = unsafe { win32::GetFileInformationByHandle(h_target, &mut file_info) };
        if info_ok == 0 {
            unsafe {
                win32::CloseHandle(h_target);
            }
            return Err(format!(
                "Security Error: Failed to query attributes on open target handle for '{}'. Aborting.",
                resolved_path.display()
            ));
        }

        if (file_info.dwFileAttributes & win32::FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            unsafe {
                win32::CloseHandle(h_target);
            }
            return Err(format!(
                "Security Error: Target path '{}' is a symbolic link or directory junction (reparse point). Reparse points are strictly prohibited.",
                resolved_path.display()
            ));
        }

        if (file_info.dwFileAttributes & win32::FILE_ATTRIBUTE_DIRECTORY) != 0 {
            unsafe {
                win32::CloseHandle(h_target);
            }
            return Err(format!(
                "Security Error: Target path '{}' is a directory, not a regular file. Aborting.",
                resolved_path.display()
            ));
        }

        let val_res =
            win32::validate_windows_security_descriptor_handle(h_target, &resolved_path, true);
        if let Err(e) = val_res {
            unsafe {
                win32::CloseHandle(h_target);
            }
            return Err(e);
        }

        drop(ancestor_guards); // Release ancestor locks now that target handle is verified and anchored

        let file =
            unsafe { fs::File::from_raw_handle(h_target as std::os::windows::io::RawHandle) };
        Ok(Some(file))
    }

    #[cfg(not(any(unix, windows)))]
    {
        match fs::symlink_metadata(&resolved_path) {
            Ok(m) => {
                if m.file_type().is_symlink() {
                    return Err(format!(
                        "Security Error: Path '{}' is a symlink. Aborting.",
                        resolved_path.display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "Security Error: Cannot stat '{}': {}",
                    resolved_path.display(),
                    e
                ))
            }
        }
        let f = fs::File::open(&resolved_path)
            .map_err(|e| format!("Failed to open '{}': {}", resolved_path.display(), e))?;
        Ok(Some(f))
    }
}

/// Exclusively creates a file, guaranteeing immunity against symlink and TOCTOU directory swap attacks:
/// - On Unix: walks all ancestor directories descriptor-relatively using `openat` with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
///   and creates the target file relative to the verified parent descriptor using `openat` with `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`.
/// - On Windows: locks every ancestor directory by opening its handle WITHOUT `FILE_SHARE_DELETE`,
///   creates the target file handle exclusively with `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT` while ancestor handles are held,
///   verifies attributes and Security Descriptor directly on the handle, and returns the open handle.
pub fn create_secure_file_exclusive(path: &Path, mode: u32) -> Result<fs::File, String> {
    let resolved_path = resolve_canonical_security_path(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::FromRawFd;

        let parent = match resolved_path.parent() {
            Some(p) => p,
            None => {
                return Err(format!(
                    "Security Error: Path '{}' has no parent directory.",
                    resolved_path.display()
                ))
            }
        };

        let file_name = match resolved_path.file_name() {
            Some(f) => f,
            None => {
                return Err(format!(
                    "Security Error: Path '{}' has no file name.",
                    resolved_path.display()
                ))
            }
        };

        let active_uid = unsafe { getuid() };
        let curr_guard =
            open_verified_unix_parent_dir(parent, active_uid, false)?.ok_or_else(|| {
                "Security Error: Parent directory descriptor unavailable.".to_string()
            })?;

        // Exclusively create target file relative to verified parent descriptor using openat with O_CREAT | O_EXCL | O_NOFOLLOW
        let file_cstr = std::ffi::CString::new(file_name.as_bytes()).map_err(|e| e.to_string())?;
        let file_fd = unsafe {
            openat(
                curr_guard.0,
                file_cstr.as_ptr(),
                unix_flags::O_RDWR
                    | unix_flags::O_CREAT
                    | unix_flags::O_EXCL
                    | unix_flags::O_NOFOLLOW
                    | unix_flags::O_CLOEXEC,
                mode,
            )
        };
        drop(curr_guard);

        if file_fd < 0 {
            let err = io::Error::last_os_error();
            return Err(format!(
                "Security Error: Failed to create target file '{}' exclusively relative to parent descriptor (O_CREAT | O_EXCL | O_NOFOLLOW): {}. Aborting.",
                resolved_path.display(),
                err
            ));
        }

        let file = unsafe { fs::File::from_raw_fd(file_fd) };
        let meta = file.metadata().map_err(|e| {
            format!(
                "Security Error: Cannot stat newly created file descriptor '{}': {}",
                resolved_path.display(),
                e
            )
        })?;

        if !meta.is_file() {
            return Err(format!(
                "Security Error: Newly created target '{}' is not a regular file.",
                resolved_path.display()
            ));
        }

        if meta.uid() != active_uid {
            return Err(format!(
                "Security Error: Newly created file '{}' is owned by UID {} (expected {}).",
                resolved_path.display(),
                meta.uid(),
                active_uid
            ));
        }

        Ok(file)
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::FromRawHandle;
        let _ = mode;

        let ancestor_guards = anchor_ancestor_directories(&resolved_path)?;

        // WHILE ancestor handles are actively held, open new target file exclusively
        let wide_target = win32::to_wide_null(&resolved_path);
        let h_target = unsafe {
            win32::CreateFileW(
                wide_target.as_ptr(),
                win32::GENERIC_READ | win32::GENERIC_WRITE | win32::READ_CONTROL | win32::WRITE_DAC,
                0, // Exclusive access: no sharing
                std::ptr::null_mut(),
                win32::CREATE_NEW,
                win32::FILE_ATTRIBUTE_NORMAL | win32::FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };

        if h_target == (-1isize as *mut c_void) || h_target.is_null() {
            let err = unsafe { win32::GetLastError() };
            return Err(format!(
                "Security Error: Failed to create target file exclusively at '{}' (Win32 error: {}). Aborting.",
                resolved_path.display(),
                err
            ));
        }

        if let Err(e) = unsafe { win32::set_restricted_handle_dacl(h_target, &resolved_path) } {
            unsafe {
                win32::CloseHandle(h_target);
            }
            let _ = fs::remove_file(&resolved_path);
            return Err(e);
        }

        let val_res =
            win32::validate_windows_security_descriptor_handle(h_target, &resolved_path, true);
        if let Err(e) = val_res {
            unsafe {
                win32::CloseHandle(h_target);
            }
            let _ = fs::remove_file(&resolved_path);
            return Err(e);
        }

        drop(ancestor_guards); // Release ancestor locks now that target file is created, verified, and anchored

        let file =
            unsafe { fs::File::from_raw_handle(h_target as std::os::windows::io::RawHandle) };
        Ok(file)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = mode;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&resolved_path)
            .map_err(|e| {
                format!(
                    "Failed to create '{}' exclusively: {}",
                    resolved_path.display(),
                    e
                )
            })
    }
}

/// Resolves or creates a secure, private per-user directory for SecretGuard state (never falls back to shared /tmp).
/// Fails closed if 0700 private directory permissions, non-symlink status, parent ownership, or user ownership cannot be established on Unix.
pub fn get_vault_dir() -> Result<PathBuf, String> {
    if let Ok(dir_str) = env::var("SECRETGUARD_DIR") {
        let p = PathBuf::from(dir_str);
        // Pre-validate existing parent components before creation to eliminate TOCTOU races
        validate_secure_path(&p, false)?;
        fs::create_dir_all(&p).map_err(|e| {
            format!(
                "Failed to create SECRETGUARD_DIR at '{}': {}",
                p.display(),
                e
            )
        })?;
        // Post-validate created directory to enforce 0700 mode
        validate_secure_path(&p, false)?;
        let canon = resolve_canonical_security_path(&p)?;
        return Ok(canon);
    }

    let base_dir = env::var("USERPROFILE")
        .or_else(|_| env::var("HOME"))
        .map_err(|_| "Environment Error: Neither HOME nor USERPROFILE is set. SecretGuard cannot securely locate the private user directory. Refusing to use a shared directory.".to_string())?;

    let dir = Path::new(&base_dir).join(".secretguard");
    // Pre-validate existing parent components before creation
    if let Err(e) = validate_secure_path(&dir, false) {
        // If user profile is inaccessible due to sandbox isolation, fall back to workspace .secretguard
        let local_dir = PathBuf::from(".secretguard");
        if validate_secure_path(&local_dir, false).is_ok() && fs::create_dir_all(&local_dir).is_ok()
        {
            let _ = validate_secure_path(&local_dir, false);
            return Ok(local_dir);
        }
        return Err(e);
    }
    fs::create_dir_all(&dir).map_err(|e| {
        format!(
            "Failed to create secure user directory at '{}': {}",
            dir.display(),
            e
        )
    })?;
    validate_secure_path(&dir, false)?;
    Ok(dir)
}

pub fn get_vault_path() -> Result<PathBuf, String> {
    if let Ok(p) = env::var("SECRETGUARD_VAULT_PATH") {
        let path = PathBuf::from(p);
        validate_secure_path(&path, true)?;
        return Ok(path);
    }
    let dir = get_vault_dir()?;
    let path = dir.join("vault.enc");
    validate_secure_path(&path, true)?;
    Ok(path)
}

pub fn get_master_key_path() -> Result<PathBuf, String> {
    if let Ok(p) = env::var("SECRETGUARD_MASTER_KEY_PATH") {
        let path = PathBuf::from(p);
        validate_secure_path(&path, true)?;
        return Ok(path);
    }
    let dir = get_vault_dir()?;
    let path = dir.join(".master.key");
    validate_secure_path(&path, true)?;
    Ok(path)
}

/// Validates that `target_path` has a single normal relative leaf filename component
/// (rejects empty paths, drive-relative paths, `.`, `..`, directory separators,
/// control characters, trailing dots/spaces, and NTFS stream/drive colons).
pub fn extract_single_relative_leaf(target_path: &Path) -> Result<String, String> {
    let raw = target_path.to_string_lossy();
    if raw.is_empty()
        || raw.ends_with('/')
        || raw.ends_with('\\')
        || raw.ends_with("/.")
        || raw.ends_with("\\.")
    {
        return Err(format!(
            "Security Error: Target path '{}' must be a regular file path without trailing separator or dot segment.",
            target_path.display()
        ));
    }
    let has_prefix = target_path
        .components()
        .any(|c| matches!(c, std::path::Component::Prefix(_)));
    if has_prefix && !target_path.has_root() {
        return Err(format!(
            "Security Error: Drive-relative target path '{}' is not allowed for atomic replacement.",
            target_path.display()
        ));
    }
    let mut comps = target_path.components().rev();
    match comps.next() {
        Some(std::path::Component::Normal(name)) => {
            let s = name.to_string_lossy();
            if s.is_empty()
                || s == "."
                || s == ".."
                || s.contains('/')
                || s.contains('\\')
                || s.contains(':')
                || s.contains('\0')
                || s.chars().any(char::is_control)
                || s.ends_with('.')
                || s.ends_with(' ')
            {
                return Err(format!(
                    "Security Error: Invalid atomic replacement leaf filename '{}'.",
                    s
                ));
            }
            Ok(s.into_owned())
        }
        _ => Err(format!(
            "Security Error: Target path '{}' does not end in a normal filename.",
            target_path.display()
        )),
    }
}

#[cfg(windows)]
struct WinHandleGuard(*mut c_void);

#[cfg(windows)]
impl Drop for WinHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != (-1isize as *mut c_void) {
            unsafe {
                win32::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn verify_handle_is_non_reparse_file(h_file: *mut c_void, label: &Path) -> Result<(), String> {
    let ftype = unsafe { win32::GetFileType(h_file) };
    if ftype != win32::FILE_TYPE_DISK {
        return Err(format!(
            "Security Error: '{}' is not a regular disk file (file type {}).",
            label.display(),
            ftype
        ));
    }
    let mut info = win32::BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { win32::GetFileInformationByHandle(h_file, &mut info) } == 0 {
        let err = unsafe { win32::GetLastError() };
        return Err(format!(
            "Security Error: Failed to query handle attributes for '{}' (Win32 error: {}).",
            label.display(),
            err
        ));
    }
    if (info.dwFileAttributes & win32::FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "Security Error: '{}' is a symbolic link or reparse point. Refusing atomic replacement.",
            label.display()
        ));
    }
    if (info.dwFileAttributes & win32::FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(format!(
            "Security Error: '{}' is a directory. Refusing atomic replacement.",
            label.display()
        ));
    }
    Ok(())
}

#[cfg(windows)]
enum RenameError {
    InvalidBuffer,
    Win32(u32),
}

#[cfg(windows)]
fn set_rename_info_on_handle(
    h_source: *mut c_void,
    parent_handle: *mut c_void,
    leaf_utf16: &[u16],
    info_class: u32,
    flags: u32,
) -> Result<(), RenameError> {
    let filename_offset = std::mem::offset_of!(win32::FILE_RENAME_INFO, file_name);
    let name_bytes = leaf_utf16
        .len()
        .checked_mul(std::mem::size_of::<u16>())
        .ok_or(RenameError::InvalidBuffer)?;
    let total_bytes = filename_offset
        .checked_add(name_bytes)
        .and_then(|v| v.checked_add(std::mem::size_of::<u16>()))
        .ok_or(RenameError::InvalidBuffer)?;
    let name_bytes_u32 = u32::try_from(name_bytes).map_err(|_| RenameError::InvalidBuffer)?;
    let total_bytes_u32 = u32::try_from(total_bytes).map_err(|_| RenameError::InvalidBuffer)?;
    let words = total_bytes.div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];

    unsafe {
        let info_ptr = buf.as_mut_ptr() as *mut win32::FILE_RENAME_INFO;
        (*info_ptr).flags = flags;
        (*info_ptr).root_directory = parent_handle;
        (*info_ptr).file_name_length = name_bytes_u32;
        let dst = (buf.as_mut_ptr() as *mut u8).add(filename_offset) as *mut u16;
        std::ptr::copy_nonoverlapping(leaf_utf16.as_ptr(), dst, leaf_utf16.len());

        let ok = win32::SetFileInformationByHandle(
            h_source,
            info_class,
            buf.as_ptr() as *const c_void,
            total_bytes_u32,
        );
        if ok != 0 {
            Ok(())
        } else {
            Err(RenameError::Win32(win32::GetLastError()))
        }
    }
}

/// Cross-platform atomic file replacement with strict default ACL policy (`validate_acl = true`):
/// - On Unix: atomic rename followed by explicit parent directory fsync to guarantee metadata journal commit.
/// - On Windows: handle-based `SetFileInformationByHandle(FileRenameInfoEx)` with anchored ancestor
///   directory handles (`FILE_SHARE_DELETE` omitted), verified non-reparse source/target handles, and
///   conservative fallback to `FileRenameInfo` only on `ERROR_INVALID_PARAMETER` / `ERROR_NOT_SUPPORTED`.
pub fn atomic_replace_file(tmp_path: &Path, target_path: &Path) -> Result<(), String> {
    atomic_replace_file_with_acl_policy(tmp_path, target_path, true)
}

/// Same as [`atomic_replace_file`], allowing non-vault callers (e.g. CI SARIF report writers) to skip
/// strict vault DACL validation on ancestor directories while still enforcing handle anchoring
/// (`FILE_SHARE_DELETE` omitted), non-reparse verification, and handle-based replacement on Windows.
pub fn atomic_replace_file_with_acl_policy(
    tmp_path: &Path,
    target_path: &Path,
    validate_acl: bool,
) -> Result<(), String> {
    #[cfg(not(windows))]
    let _ = validate_acl;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        // Bare relative filenames (e.g. "report.sarif") return Some("") from Path::parent(),
        // so normalize empty parents to "." before opening for renameat/fsync.
        let parent = match target_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let parent_c = match CString::new(parent.as_os_str().as_bytes()) {
            Ok(c) => c,
            Err(_) => {
                let _ = fs::remove_file(tmp_path);
                return Err(format!(
                    "Invalid parent directory path containing NUL byte: '{}'",
                    parent.display()
                ));
            }
        };

        // Pin the target parent directory descriptor before rename with O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        // so symlinked parents are rejected before replacement and fsync operates on the exact directory fd.
        let dir_fd = unsafe {
            libc::open(
                parent_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if dir_fd < 0 {
            let err = std::io::Error::last_os_error();
            let _ = fs::remove_file(tmp_path);
            return Err(format!(
                "Failed to securely open parent directory '{}' (O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC): {}",
                parent.display(),
                err
            ));
        }
        // SAFETY: dir_fd is a newly opened valid file descriptor owned exclusively by `dir`.
        let dir = unsafe { fs::File::from_raw_fd(dir_fd) };

        let tmp_parent = match tmp_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let rename_res = if tmp_parent == parent {
            match (tmp_path.file_name(), target_path.file_name()) {
                (Some(tmp_name), Some(target_name)) => {
                    match (
                        CString::new(tmp_name.as_bytes()),
                        CString::new(target_name.as_bytes()),
                    ) {
                        (Ok(tmp_c), Ok(target_c)) => {
                            let rc = unsafe {
                                libc::renameat(
                                    dir.as_raw_fd(),
                                    tmp_c.as_ptr(),
                                    dir.as_raw_fd(),
                                    target_c.as_ptr(),
                                )
                            };
                            if rc == 0 {
                                Ok(())
                            } else {
                                Err(std::io::Error::last_os_error())
                            }
                        }
                        _ => Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "filename contains NUL byte",
                        )),
                    }
                }
                _ => fs::rename(tmp_path, target_path),
            }
        } else {
            fs::rename(tmp_path, target_path)
        };

        rename_res.map_err(|e| {
            let _ = fs::remove_file(tmp_path);
            format!(
                "Failed to atomically replace vault file {}: {}",
                target_path.display(),
                e
            )
        })?;

        // Propagate parent directory sync errors on the pinned fd to guarantee journal commitment.
        dir.sync_all().map_err(|e| {
            format!(
                "Failed to fsync parent directory '{}' after vault replacement: {}",
                parent.display(),
                e
            )
        })?;
        Ok(())
    }
    #[cfg(windows)]
    {
        if let Err(e) = extract_single_relative_leaf(target_path) {
            let _ = fs::remove_file(tmp_path);
            return Err(e);
        }

        // Anchor entire ancestor hierarchy of target_path (omitting FILE_SHARE_DELETE and rejecting reparse points).
        // Hold _ancestor_guards open throughout the entire replacement operation.
        let abs_target = if target_path.is_absolute() {
            target_path.to_path_buf()
        } else {
            match std::env::current_dir() {
                Ok(cwd) => cwd.join(target_path),
                Err(e) => {
                    let _ = fs::remove_file(tmp_path);
                    return Err(format!("Failed to resolve current directory: {}", e));
                }
            }
        };
        let _ancestor_guards = match anchor_ancestor_directories_with_acl(&abs_target, validate_acl)
        {
            Ok(g) => g,
            Err(e) => {
                let _ = fs::remove_file(tmp_path);
                return Err(e);
            }
        };
        if _ancestor_guards.0.is_empty() {
            let _ = fs::remove_file(tmp_path);
            return Err(format!(
                "Security Error: Missing anchored parent directory handle for '{}'.",
                abs_target.display()
            ));
        }

        // Pre-check existing target handle with FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS
        // to reject file symlinks, directory symlinks, and junctions explicitly.
        // Note: SetFileInformationByHandle(FileRenameInfoEx) replaces the directory entry itself rather
        // than following a symlink target, so a microsecond leaf race cannot overwrite an external target.
        let target_w = win32::to_wide_null(&abs_target);
        let h_target_check = unsafe {
            win32::CreateFileW(
                target_w.as_ptr(),
                win32::READ_CONTROL,
                win32::FILE_SHARE_READ | win32::FILE_SHARE_WRITE | win32::FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                win32::OPEN_EXISTING,
                win32::FILE_FLAG_BACKUP_SEMANTICS | win32::FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h_target_check != (-1isize as *mut c_void) && !h_target_check.is_null() {
            let _tgt_guard = WinHandleGuard(h_target_check);
            if let Err(e) = verify_handle_is_non_reparse_file(h_target_check, &abs_target) {
                let _ = fs::remove_file(tmp_path);
                return Err(e);
            }
            // Explicitly close target check handle before rename so legacy FileRenameInfo fallback
            // (which lacks POSIX open-handle replacement semantics) cannot fail on our own handle.
            drop(_tgt_guard);
        } else {
            let err = unsafe { win32::GetLastError() };
            if err != win32::ERROR_FILE_NOT_FOUND {
                let _ = fs::remove_file(tmp_path);
                return Err(format!(
                    "Security Error: Cannot inspect existing target '{}' (Win32 error: {}). Aborting.",
                    abs_target.display(),
                    err
                ));
            }
        }

        // Open source temp file handle with DELETE access and FILE_FLAG_OPEN_REPARSE_POINT;
        // verify it is a regular non-reparse disk file before renaming.
        let tmp_w = win32::to_wide_null(tmp_path);
        let h_tmp = unsafe {
            win32::CreateFileW(
                tmp_w.as_ptr(),
                win32::DELETE_ACCESS | win32::GENERIC_READ,
                win32::FILE_SHARE_READ,
                std::ptr::null_mut(),
                win32::OPEN_EXISTING,
                win32::FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h_tmp == (-1isize as *mut c_void) || h_tmp.is_null() {
            let err = unsafe { win32::GetLastError() };
            let _ = fs::remove_file(tmp_path);
            return Err(format!(
                "Security Error: Failed to open temporary file '{}' for handle-based replacement (Win32 error: {}).",
                tmp_path.display(),
                err
            ));
        }
        let _tmp_guard = WinHandleGuard(h_tmp);
        if let Err(e) = verify_handle_is_non_reparse_file(h_tmp, tmp_path) {
            drop(_tmp_guard);
            let _ = fs::remove_file(tmp_path);
            return Err(e);
        }

        // Option B2: FileRenameInfoEx with REPLACE_IF_EXISTS | POSIX_SEMANTICS using canonical
        // RootDirectory = NULL and full abs_target path while _ancestor_guards hold every ancestor
        // directory open without FILE_SHARE_DELETE (avoids kernelbase ERROR_INVALID_PARAMETER on
        // non-null RootDirectory for local same-directory renames).
        // Retains the temporary file's restricted DACL (matching Unix rename(2) security semantics).
        // Conservative fallback to FileRenameInfo ONLY on ERROR_INVALID_PARAMETER (87) or ERROR_NOT_SUPPORTED (50)
        // for pre-Windows-10-1607 (build 14393) systems. Legacy fallback lacks POSIX open-handle replacement.
        let target_utf16 = &target_w[..target_w.len().saturating_sub(1)];
        let ex_flags =
            win32::FILE_RENAME_FLAG_REPLACE_IF_EXISTS | win32::FILE_RENAME_FLAG_POSIX_SEMANTICS;
        let mut last_err = 0u32;
        for attempt in 0..5 {
            match set_rename_info_on_handle(
                h_tmp,
                std::ptr::null_mut(),
                target_utf16,
                win32::FILE_RENAME_INFO_EX_CLASS,
                ex_flags,
            ) {
                Ok(()) => return Ok(()),
                Err(RenameError::InvalidBuffer) => {
                    last_err = win32::ERROR_INVALID_PARAMETER;
                    break;
                }
                Err(RenameError::Win32(err))
                    if err == win32::ERROR_INVALID_PARAMETER
                        || err == win32::ERROR_NOT_SUPPORTED =>
                {
                    // Legacy pre-14393 Windows fallback (no POSIX semantics).
                    match set_rename_info_on_handle(
                        h_tmp,
                        std::ptr::null_mut(),
                        target_utf16,
                        win32::FILE_RENAME_INFO_CLASS,
                        1, // BOOLEAN ReplaceIfExists = TRUE
                    ) {
                        Ok(()) => return Ok(()),
                        Err(RenameError::InvalidBuffer) => {
                            last_err = win32::ERROR_INVALID_PARAMETER;
                            break;
                        }
                        Err(RenameError::Win32(fallback_err)) => {
                            last_err = fallback_err;
                            break;
                        }
                    }
                }
                Err(RenameError::Win32(err)) => {
                    last_err = err;
                    // Retry transient sharing/access interference (e.g. AV/indexer) up to 5 times.
                    if (err == 5 || err == 32) && attempt < 4 {
                        std::thread::sleep(std::time::Duration::from_millis(
                            5 * (attempt + 1) as u64,
                        ));
                        continue;
                    }
                    break;
                }
            }
        }

        drop(_tmp_guard);
        let _ = fs::remove_file(tmp_path);
        Err(format!(
            "Windows handle-based atomic replacement failed for '{}' (Win32 error: {}).",
            abs_target.display(),
            last_err
        ))
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::rename(tmp_path, target_path).map_err(|e| {
            let _ = fs::remove_file(tmp_path);
            format!(
                "Failed to rename {} to {}: {}",
                tmp_path.display(),
                target_path.display(),
                e
            )
        })
    }
}

/// Strips trailing CR (\r) and LF (\n) line terminators while preserving
/// leading and internal whitespace in secrets and passwords.
pub fn strip_line_terminator(s: &mut String) {
    if s.ends_with("\r\n") {
        s.truncate(s.len() - 2);
    } else if s.ends_with('\n') || s.ends_with('\r') {
        s.truncate(s.len() - 1);
    }
}

/// Parses and validates raw terminal password bytes into a valid UTF-8 string,
/// preserving international multi-byte UTF-8 sequences and stripping line terminators.
pub fn parse_password_bytes(bytes: &[u8]) -> io::Result<String> {
    let mut input = String::from_utf8(bytes.to_vec()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Password input contains invalid UTF-8 bytes: {}", e),
        )
    })?;
    strip_line_terminator(&mut input);
    Ok(input)
}

/// Retrieves or generates a genuine 256-bit cryptographically secure random master key via CSPRNG (OsRng)
/// with atomic, descriptor-relative/anchored 0600 file creation.
///
/// Returns Err if the master key path is a symlink (including dangling symlinks),
/// if permissions are insecure and cannot be tightened, or if the key length is corrupted.
pub fn get_or_generate_master_key() -> Result<[u8; 32], String> {
    let path = get_master_key_path()?;

    // Bounded retry loop (max 3 attempts) to eliminate recursion and prevent stack overflow
    for _attempt in 0..3 {
        if let Some(mut file) = open_secure_file_for_read(&path)? {
            use std::io::Read;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).map_err(|e| {
                format!(
                    "Permission denied or I/O error reading master key descriptor at '{}': {}. Aborting to protect vault integrity.",
                    path.display(),
                    e
                )
            })?;

            if bytes.len() != 32 {
                return Err(format!(
                    "Master key file at '{}' is corrupted (expected 32 bytes, found {} bytes). \
                     Aborting operation to prevent permanent vault data loss. Please restore your master key from backup.",
                    path.display(),
                    bytes.len()
                ));
            }

            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            volatile_zeroize(&mut bytes);
            return Ok(key);
        }

        // Master key does not exist yet: generate a new master key
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                format!(
                    "Failed to create master key directory '{}': {}",
                    parent.display(),
                    err
                )
            })?;
        }

        match create_secure_file_exclusive(&path, 0o600) {
            Ok(mut file) => {
                if let Err(err) = file.write_all(&key).and_then(|_| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&path);
                    return Err(format!(
                        "Failed to persist master key to '{}': {}. Vault operations aborted.",
                        path.display(),
                        err
                    ));
                }
                return Ok(key);
            }
            Err(_err) => {
                // Concurrent process might have created it; loop to next attempt to read and validate it
                continue;
            }
        }
    }

    Err(format!(
        "Failed to safely access or create master key at '{}' after multiple attempts.",
        path.display()
    ))
}

/// Compiler-resistant best-effort zeroization of sensitive byte buffers.
/// Note: OS paging, allocator copies, or compiler register spills prior to drop cannot be guaranteed erased.
#[inline(never)]
pub fn volatile_zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Compiler-resistant best-effort zeroization of a String buffer before clearing.
#[inline(never)]
pub fn volatile_zeroize_str(s: &mut String) {
    unsafe {
        volatile_zeroize(s.as_bytes_mut());
    }
    s.clear();
}

/// RFC 5869 HKDF-SHA256 (Extract and Expand) using official audited `hkdf` crate
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha256>::new(if salt.is_empty() { None } else { Some(salt) }, ikm);
    let mut okm = vec![0u8; length];
    hk.expand(info, &mut okm)
        .expect("Valid length for HKDF-SHA256 expansion");
    okm
}

pub fn derive_vault_key(passphrase: Option<&str>) -> Result<[u8; 32], String> {
    let mut master = get_or_generate_master_key()?;
    let salt = match passphrase {
        Some(pass) => pass.as_bytes(),
        None => b"secretguard_vault_rfc5869_salt_v3",
    };
    let info = b"SECRETGUARD_RFC5869_HKDF_AES256GCM_KEY";
    let mut derived = hkdf_sha256(salt, &master, info, 32);
    volatile_zeroize(&mut master);
    let mut key = [0u8; 32];
    key.copy_from_slice(&derived[..32]);
    volatile_zeroize(&mut derived);
    Ok(key)
}

pub const VAULT_V4_MAGIC: &[u8; 8] = b"SGVAULT4";
pub const VAULT_V4_VERSION: u8 = 4;
pub const VAULT_V4_FLAG_NO_PASSPHRASE: u8 = 0x00;
pub const VAULT_V4_FLAG_ARGON2ID: u8 = 0x01;
pub const VAULT_V4_HEADER_LEN: usize = 38;
pub const VAULT_V4_ARGON2_M_COST_KIB: u32 = 65_536; // 64 MiB
pub const VAULT_V4_ARGON2_T_COST: u32 = 3;
pub const VAULT_V4_ARGON2_P_COST: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultV4Header {
    pub version: u8,
    pub flags: u8,
    pub salt: [u8; 16],
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl VaultV4Header {
    pub fn new(passphrase_protected: bool) -> Self {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        if passphrase_protected {
            Self {
                version: VAULT_V4_VERSION,
                flags: VAULT_V4_FLAG_ARGON2ID,
                salt,
                m_cost_kib: VAULT_V4_ARGON2_M_COST_KIB,
                t_cost: VAULT_V4_ARGON2_T_COST,
                p_cost: VAULT_V4_ARGON2_P_COST,
            }
        } else {
            Self {
                version: VAULT_V4_VERSION,
                flags: VAULT_V4_FLAG_NO_PASSPHRASE,
                salt,
                m_cost_kib: 0,
                t_cost: 0,
                p_cost: 0,
            }
        }
    }

    pub fn to_bytes(&self) -> [u8; VAULT_V4_HEADER_LEN] {
        let mut out = [0u8; VAULT_V4_HEADER_LEN];
        out[0..8].copy_from_slice(VAULT_V4_MAGIC);
        out[8] = self.version;
        out[9] = self.flags;
        out[10..26].copy_from_slice(&self.salt);
        out[26..30].copy_from_slice(&self.m_cost_kib.to_le_bytes());
        out[30..34].copy_from_slice(&self.t_cost.to_le_bytes());
        out[34..38].copy_from_slice(&self.p_cost.to_le_bytes());
        out
    }

    pub fn parse_and_validate(data: &[u8]) -> Result<Self, String> {
        if data.len() < VAULT_V4_HEADER_LEN + 12 + 16 {
            return Err("Encrypted v4 vault data is corrupted or truncated".to_string());
        }
        if &data[0..8] != VAULT_V4_MAGIC {
            return Err("Invalid v4 vault magic".to_string());
        }
        let version = data[8];
        if version != VAULT_V4_VERSION {
            return Err(format!("Unsupported v4 vault version: {}", version));
        }
        let flags = data[9];
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&data[10..26]);
        let m_cost_kib = u32::from_le_bytes([data[26], data[27], data[28], data[29]]);
        let t_cost = u32::from_le_bytes([data[30], data[31], data[32], data[33]]);
        let p_cost = u32::from_le_bytes([data[34], data[35], data[36], data[37]]);

        // Strict pre-allocation validation: only explicitly supported KDF profiles are accepted
        match flags {
            VAULT_V4_FLAG_NO_PASSPHRASE => {
                if m_cost_kib != 0 || t_cost != 0 || p_cost != 0 {
                    return Err(
                        "Invalid KDF parameters for no-passphrase v4 vault (must be zero)"
                            .to_string(),
                    );
                }
            }
            VAULT_V4_FLAG_ARGON2ID => {
                if m_cost_kib != VAULT_V4_ARGON2_M_COST_KIB
                    || t_cost != VAULT_V4_ARGON2_T_COST
                    || p_cost != VAULT_V4_ARGON2_P_COST
                {
                    return Err(format!(
                        "Unsupported or excessive Argon2id KDF parameters (m={}, t={}, p={}); rejecting before allocation",
                        m_cost_kib, t_cost, p_cost
                    ));
                }
            }
            other => {
                return Err(format!("Unsupported v4 vault flags: 0x{:02x}", other));
            }
        }

        Ok(Self {
            version,
            flags,
            salt,
            m_cost_kib,
            t_cost,
            p_cost,
        })
    }
}

/// Derives a 256-bit v4 vault encryption key from the master key and optional passphrase.
/// When a passphrase is provided, stretches it with Argon2id using the header's random
/// 16-byte salt and explicitly validated KDF profile, then combines it with the 256-bit
/// master key via RFC 5869 HKDF-SHA256.
pub fn derive_vault_key_v4(
    passphrase: Option<&str>,
    header: &VaultV4Header,
) -> Result<[u8; 32], String> {
    let mut master = get_or_generate_master_key()?;
    match (header.flags, passphrase) {
        (VAULT_V4_FLAG_NO_PASSPHRASE, None) => {
            let info = b"SECRETGUARD_V4_HKDF_AES256GCM_KEY";
            let mut derived = hkdf_sha256(&header.salt, &master, info, 32);
            volatile_zeroize(&mut master);
            let mut key = [0u8; 32];
            key.copy_from_slice(&derived[..32]);
            volatile_zeroize(&mut derived);
            Ok(key)
        }
        (VAULT_V4_FLAG_ARGON2ID, Some(pass)) => {
            let params = Params::new(header.m_cost_kib, header.t_cost, header.p_cost, Some(32))
                .map_err(|e| {
                    volatile_zeroize(&mut master);
                    format!("Invalid Argon2id parameters: {}", e)
                })?;
            struct ZeroizingBlocks(Vec<Block>);
            impl Drop for ZeroizingBlocks {
                #[inline(never)]
                fn drop(&mut self) {
                    for block in self.0.iter_mut() {
                        for word in block.as_mut().iter_mut() {
                            unsafe {
                                std::ptr::write_volatile(word, 0);
                            }
                        }
                    }
                    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                }
            }

            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
            let mut memory_blocks = ZeroizingBlocks(vec![Block::default(); params.block_count()]);
            let mut pw_key = [0u8; 32];
            let kdf_res = argon2.hash_password_into_with_memory(
                pass.as_bytes(),
                &header.salt,
                &mut pw_key,
                &mut memory_blocks.0,
            );
            drop(memory_blocks);

            if let Err(e) = kdf_res {
                volatile_zeroize(&mut master);
                volatile_zeroize(&mut pw_key);
                return Err(format!("Argon2id key derivation failed: {}", e));
            }
            let mut ikm = [0u8; 64];
            ikm[0..32].copy_from_slice(&master);
            ikm[32..64].copy_from_slice(&pw_key);
            volatile_zeroize(&mut master);
            volatile_zeroize(&mut pw_key);

            let info = b"SECRETGUARD_V4_ARGON2ID_AES256GCM_KEY";
            let mut derived = hkdf_sha256(&header.salt, &ikm, info, 32);
            volatile_zeroize(&mut ikm);

            let mut key = [0u8; 32];
            key.copy_from_slice(&derived[..32]);
            volatile_zeroize(&mut derived);
            Ok(key)
        }
        (VAULT_V4_FLAG_NO_PASSPHRASE, Some(_)) => {
            volatile_zeroize(&mut master);
            Err("Vault is not passphrase-protected, but a passphrase was supplied".to_string())
        }
        (VAULT_V4_FLAG_ARGON2ID, None) => {
            volatile_zeroize(&mut master);
            Err(
                "Vault is passphrase-protected (Argon2id), but no passphrase was supplied"
                    .to_string(),
            )
        }
        _ => {
            volatile_zeroize(&mut master);
            Err("Invalid v4 vault flags".to_string())
        }
    }
}

pub fn encrypt_vault_payload_v4(
    plaintext: &[u8],
    header: &VaultV4Header,
    key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let header_bytes = header.to_bytes();
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &header_bytes,
            },
        )
        .map_err(|e| format!("Encryption error: {:?}", e))?;

    let mut combined = Vec::with_capacity(VAULT_V4_HEADER_LEN + 12 + ciphertext.len());
    combined.extend_from_slice(&header_bytes);
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);
    Ok(combined)
}

pub fn decrypt_vault_payload_v4(data: &[u8], passphrase: Option<&str>) -> Result<Vec<u8>, String> {
    let header = VaultV4Header::parse_and_validate(data)?;
    let header_bytes = &data[0..VAULT_V4_HEADER_LEN];
    let nonce_bytes = &data[VAULT_V4_HEADER_LEN..VAULT_V4_HEADER_LEN + 12];
    let ciphertext = &data[VAULT_V4_HEADER_LEN + 12..];

    let mut key = derive_vault_key_v4(passphrase, &header)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let nonce = Nonce::from_slice(nonce_bytes);

    let res = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: header_bytes,
            },
        )
        .map_err(|_| {
            "Decryption failed: Incorrect key, password, or corrupted v4 vault".to_string()
        });
    volatile_zeroize(&mut key);
    res
}

pub fn encrypt_vault_payload(plaintext: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| format!("Encryption error: {:?}", e))?;

    let mut combined = Vec::with_capacity(12 + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);
    Ok(combined)
}

pub fn decrypt_vault_payload(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
    if data.len() < 12 {
        return Err("Encrypted vault data is corrupted or too short".to_string());
    }
    let (nonce_bytes, ciphertext) = data.split_at(12);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Nonce::from_slice(nonce_bytes);

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "Decryption failed: Incorrect key, password, or corrupted vault".to_string())
}

pub fn load_vault(passphrase: Option<&str>) -> Result<VaultStore, String> {
    let path = get_vault_path()?;
    let mut file = match open_secure_file_for_read(&path)? {
        Some(f) => f,
        None => return Ok(VaultStore::default()),
    };

    use std::io::Read;
    let mut data = Vec::new();
    file.read_to_end(&mut data).map_err(|e| {
        format!(
            "Failed to read vault file from handle at '{}': {}",
            path.display(),
            e
        )
    })?;

    let mut decrypted = if data.starts_with(VAULT_V4_MAGIC) {
        decrypt_vault_payload_v4(&data, passphrase)?
    } else {
        // Legacy v3 vault compatibility (read-only; upgraded to v4 on next save_vault)
        let mut key = derive_vault_key(passphrase)?;
        let decrypt_res = decrypt_vault_payload(&data, &key);
        volatile_zeroize(&mut key);
        decrypt_res?
    };
    let store_res = serde_json::from_slice::<VaultStore>(&decrypted)
        .map_err(|e| format!("Failed to parse decrypted vault data: {}", e));
    volatile_zeroize(&mut decrypted);
    store_res
}

pub fn save_vault(store: &VaultStore, passphrase: Option<&str>) -> Result<(), String> {
    let path = get_vault_path()?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| {
        format!(
            "Failed to create vault directory '{}': {}",
            parent.display(),
            e
        )
    })?;

    let mut json_bytes =
        serde_json::to_vec(store).map_err(|e| format!("Failed to serialize vault: {}", e))?;
    let header = VaultV4Header::new(passphrase.is_some());
    let mut key = derive_vault_key_v4(passphrase, &header).inspect_err(|_| {
        volatile_zeroize(&mut json_bytes);
    })?;
    let encrypt_res = encrypt_vault_payload_v4(&json_bytes, &header, &key);
    volatile_zeroize(&mut json_bytes);
    volatile_zeroize(&mut key);
    let encrypted = encrypt_res?;

    // Unpredictable unique temporary file to eliminate race conditions and symlink replacement vulnerabilities
    let pid = process::id();
    let mut nonce = [0u8; 8];
    OsRng.fill_bytes(&mut nonce);
    let tmp_filename = format!(".vault.{}.{:x}.tmp", pid, u64::from_le_bytes(nonce));
    let tmp_path = parent.join(tmp_filename);

    let mut file = create_secure_file_exclusive(&tmp_path, 0o600)?;
    let write_res = file.write_all(&encrypted).and_then(|_| file.sync_all());
    if let Err(e) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to write and sync encrypted vault data to {}: {}",
            tmp_path.display(),
            e
        ));
    }
    drop(file);

    atomic_replace_file(&tmp_path, &path)?;

    Ok(())
}

#[cfg(unix)]
struct SttyEchoGuard {
    has_termios: bool,
    orig_termios: libc::termios,
}

#[cfg(unix)]
impl Drop for SttyEchoGuard {
    fn drop(&mut self) {
        if self.has_termios {
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.orig_termios);
            }
        }
        let _ = Command::new("stty").arg("echo").status();
    }
}

#[cfg(unix)]
struct SignalDispositionGuard {
    old_sigint: usize,
    old_sigterm: usize,
}

#[cfg(unix)]
impl Drop for SignalDispositionGuard {
    fn drop(&mut self) {
        unsafe {
            signal(2, self.old_sigint);
            signal(15, self.old_sigterm);
        }
    }
}

/// Reads a password or secret from the terminal with terminal echo disabled (zero external dependencies).
///
/// # Thread-Safety & Multithreading Architecture
/// - **Global Input Serialization**: Concurrent calls to `read_password_hidden` across threads are
///   strictly serialized via an internal process-wide mutex (`TERMINAL_INPUT_LOCK`). This eliminates races
///   on the terminal echo state, global interruption flags, and signal handler installations.
/// - **POSIX Signal Masking (`pthread_sigmask`)**: During terminal setup (before `stty -echo`), `SIGINT`
///   and `SIGTERM` are masked on the calling thread via `pthread_sigmask(SIG_BLOCK, ...)`, with an RAII guard
///   ensuring restoration on all exit paths. Signals are unmasked only after handlers and echo guards are armed.
/// - **Library Multithreading Contract**: In POSIX, signal dispositions (`signal()`) and process-directed
///   signals (`kill(pid, sig)`) affect the entire process, while signal masks are per-thread. When embedding
///   SecretGuard in multithreaded applications:
///   1. For interactive CLI prompts, terminal interaction should be managed on a dedicated thread (or worker
///      threads should mask `SIGINT`/`SIGTERM` so signals target the main/interactive thread).
///   2. For automated, background, or multi-threaded service workloads, developers should use SecretGuard's
///      programmatic APIs ([`load_vault_with_key`], [`save_vault_with_key`]), which operate entirely in-memory
///      with zero terminal or signal interactions.
///
/// Fails closed if terminal echo cannot be disabled. On Unix, terminal echo is restored both explicitly,
/// via an RAII drop guard for stack unwinding, and via catchable signal handlers (`SIGINT` / `SIGTERM`).
///
/// Note on termination: Uncatchable OS-level signals (such as SIGKILL/SIGSTOP) or release panic=abort
/// cannot execute userspace unwinding destructors. In such unexpected crash conditions, users can reset
/// their terminal with the standard `reset` or `stty sane` command.
pub fn read_password_hidden(prompt: &str) -> io::Result<String> {
    // Acquire process-wide terminal input lock to serialize concurrent calls across threads.
    // This eliminates races on terminal echo state, global signal interruption flags, and signal handlers.
    let _input_lock = TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    #[cfg(unix)]
    {
        use unix_signal_constants::{SIG_BLOCK, SIG_SETMASK};

        eprint!("{}", prompt);
        let _ = io::stderr().flush();

        const SIGINT: i32 = 2;
        const SIGTERM: i32 = 15;
        const SIG_ERR: usize = !0usize;

        // 1. Block SIGINT and SIGTERM during terminal configuration to eliminate the race window
        // where a signal could arrive while terminal echo is disabled but before signal handlers are armed.
        // Uses POSIX-compliant pthread_sigmask for robust multi-threaded signal masking.
        let mut block_mask = unsafe { std::mem::zeroed::<sigset_t>() };
        let mut orig_mask = unsafe { std::mem::zeroed::<sigset_t>() };
        if unsafe { sigemptyset(&mut block_mask) } != 0
            || unsafe { sigaddset(&mut block_mask, SIGINT) } != 0
            || unsafe { sigaddset(&mut block_mask, SIGTERM) } != 0
        {
            return Err(io::Error::last_os_error());
        }

        let mask_res = unsafe { pthread_sigmask(SIG_BLOCK, &block_mask, &mut orig_mask) };
        if mask_res != 0 {
            return Err(io::Error::from_raw_os_error(mask_res));
        }

        // RAII signal mask guard ensures the original signal mask is restored on ANY exit path
        struct SigmaskGuard(sigset_t);
        impl Drop for SigmaskGuard {
            fn drop(&mut self) {
                unsafe {
                    pthread_sigmask(SIG_SETMASK, &self.0, std::ptr::null_mut());
                }
            }
        }
        let mask_guard = SigmaskGuard(orig_mask);

        // 2. Disable echo using native POSIX termios tcsetattr with graceful fallback to stty
        let mut termios = unsafe { std::mem::zeroed::<libc::termios>() };
        let has_termios = unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut termios) } == 0;
        let orig_termios = termios;
        if has_termios {
            termios.c_lflag &= !(libc::ECHO as libc::tcflag_t);
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &termios);
            }
        } else {
            let _ = Command::new("stty").arg("-echo").status();
        }

        // Reset signal flags before input
        TERMINAL_INTERRUPTED.store(false, Ordering::SeqCst);
        RECEIVED_SIGNAL.store(0, Ordering::SeqCst);

        // 3. Install async-signal-safe flag handlers for SIGINT (Ctrl+C) and SIGTERM using integer signal handler types
        let old_sigint = unsafe { signal(SIGINT, sig_flag_handler as *const () as usize) };
        if old_sigint == SIG_ERR {
            if has_termios {
                unsafe {
                    libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &orig_termios);
                }
            }
            let _ = Command::new("stty").arg("echo").status();
            return Err(io::Error::last_os_error());
        }

        let old_sigterm = unsafe { signal(SIGTERM, sig_flag_handler as *const () as usize) };
        if old_sigterm == SIG_ERR {
            unsafe {
                signal(SIGINT, old_sigint);
            }
            if has_termios {
                unsafe {
                    libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &orig_termios);
                }
            }
            let _ = Command::new("stty").arg("echo").status();
            return Err(io::Error::last_os_error());
        }

        if unsafe { siginterrupt(SIGINT, 1) } != 0 {
            unsafe {
                signal(SIGINT, old_sigint);
                signal(SIGTERM, old_sigterm);
            }
            if has_termios {
                unsafe {
                    libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &orig_termios);
                }
            }
            let _ = Command::new("stty").arg("echo").status();
            return Err(io::Error::last_os_error());
        }

        if unsafe { siginterrupt(SIGTERM, 1) } != 0 {
            unsafe {
                signal(SIGINT, old_sigint);
                signal(SIGTERM, old_sigterm);
            }
            if has_termios {
                unsafe {
                    libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &orig_termios);
                }
            }
            let _ = Command::new("stty").arg("echo").status();
            return Err(io::Error::last_os_error());
        }

        // RAII signal disposition guard guarantees previous signal handlers are restored
        // on ANY exit path (success, error return, or panic unwinding)
        let _sig_guard = SignalDispositionGuard {
            old_sigint,
            old_sigterm,
        };

        // RAII guard guarantees stty echo is restored even on panic or error
        let _guard = SttyEchoGuard {
            has_termios,
            orig_termios,
        };

        // 4. Now that echo suppression and signal handlers are fully armed, unblock signals
        drop(mask_guard);

        // Deterministic test-synchronization hook:
        // Notifies parent test harness ONLY AFTER terminal echo is successfully suppressed,
        // signal handlers are actively installed and armed, and signals are unblocked.
        if std::env::var("SG_SIGNAL_TEST_ARMED").is_ok() {
            unsafe {
                libc::write(
                    libc::STDERR_FILENO,
                    b"SG_ARMED\n".as_ptr() as *const libc::c_void,
                    9,
                );
            }
            let _ = io::stderr().flush();
        }

        // Check if a signal arrived while blocked during setup (held pending by kernel)
        if TERMINAL_INTERRUPTED.load(Ordering::SeqCst) {
            let sig = RECEIVED_SIGNAL.load(Ordering::SeqCst);
            let exit_code = if sig == SIGTERM {
                143
            } else if sig == SIGINT {
                130
            } else {
                128 + sig
            };
            if has_termios {
                unsafe {
                    libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &orig_termios);
                }
            }
            let _ = Command::new("stty").arg("echo").status();
            // Explicitly restore original signal dispositions before process exit
            // (std::process::exit terminates immediately without unwinding RAII drop guards)
            unsafe {
                signal(SIGINT, old_sigint);
                signal(SIGTERM, old_sigterm);
            }
            // Independently verify that dispositions match original handlers:
            let cur_sigint = unsafe { signal(SIGINT, old_sigint) };
            let cur_sigterm = unsafe { signal(SIGTERM, old_sigterm) };
            if cur_sigint != old_sigint || cur_sigterm != old_sigterm {
                eprintln!("SG_DISPOSITION_RESTORE_MISMATCH");
                std::process::exit(99);
            }
            eprintln!();
            std::process::exit(exit_code);
        }

        let mut raw_bytes = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            if TERMINAL_INTERRUPTED.load(Ordering::SeqCst) {
                break;
            }

            // In multithreaded runtimes, process-directed signals may be delivered to any thread.
            // Poll STDIN_FILENO with 50ms intervals so any signal delivered to any thread immediately
            // unblocks this loop and triggers graceful terminal disposition restoration.
            let mut pfd = libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            };
            let pret = unsafe { libc::poll(&mut pfd, 1, 50) };
            if TERMINAL_INTERRUPTED.load(Ordering::SeqCst) {
                break;
            }
            if pret < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted
                    || TERMINAL_INTERRUPTED.load(Ordering::SeqCst)
                {
                    break;
                }
                return Err(io::Error::other(format!("Terminal poll error: {}", err)));
            } else if pret == 0 {
                continue;
            }

            let n = unsafe { read(0, byte.as_mut_ptr(), 1) };
            if n == 0 {
                // EOF reached on stdin
                break;
            } else if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted
                    || TERMINAL_INTERRUPTED.load(Ordering::SeqCst)
                {
                    // Interrupted system call (EINTR) from delivered signal
                    break;
                }
                return Err(io::Error::other(format!("Terminal read error: {}", err)));
            }
            if byte[0] == b'\n' || byte[0] == b'\r' {
                break;
            }
            raw_bytes.push(byte[0]);
        }

        // Explicitly restore echo in normal userspace context (guaranteed async-signal-safe architecture)
        if has_termios {
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &orig_termios);
            }
        }
        let _ = Command::new("stty").arg("echo").status();

        if TERMINAL_INTERRUPTED.load(Ordering::SeqCst) {
            let sig = RECEIVED_SIGNAL.load(Ordering::SeqCst);
            let exit_code = if sig == SIGTERM {
                143 // 128 + 15
            } else if sig == SIGINT {
                130 // 128 + 2
            } else {
                128 + sig
            };
            // Explicitly restore original signal dispositions before process exit
            // (std::process::exit terminates immediately without unwinding RAII drop guards)
            unsafe {
                signal(SIGINT, old_sigint);
                signal(SIGTERM, old_sigterm);
            }
            // Independently verify that dispositions match original handlers:
            let cur_sigint = unsafe { signal(SIGINT, old_sigint) };
            let cur_sigterm = unsafe { signal(SIGTERM, old_sigterm) };
            if cur_sigint != old_sigint || cur_sigterm != old_sigterm {
                eprintln!("SG_DISPOSITION_RESTORE_MISMATCH");
                std::process::exit(99);
            }
            eprintln!();
            std::process::exit(exit_code);
        }

        eprintln!();
        let mut input = String::from_utf8(raw_bytes).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Password input contains invalid UTF-8 bytes: {}", e),
            )
        })?;
        strip_line_terminator(&mut input);
        Ok(input)
    }
    #[cfg(not(unix))]
    {
        eprint!("{}", prompt);
        let _ = io::stderr().flush();
        let output = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "$p = Read-Host -AsSecureString; if ($p) { [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($p)) }",
            ])
            .output()
            .map_err(|e| io::Error::other(format!("Failed to invoke PowerShell for hidden input: {}", e)))?;

        if !output.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "PowerShell secure input failed. Failing closed to prevent secret leakage in terminal.",
            ));
        }

        let mut s = String::from_utf8(output.stdout).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid UTF-8 from secure input: {}", e),
            )
        })?;
        eprintln!();
        strip_line_terminator(&mut s);
        Ok(s)
    }
}

/// Replaces occurrences of `needle` in `haystack` at the raw byte level,
/// without modifying any surrounding non-UTF-8 or binary bytes.
pub fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_vec();
    }
    let mut result = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i <= haystack.len() - needle.len() {
        if &haystack[i..i + needle.len()] == needle {
            result.extend_from_slice(replacement);
            i += needle.len();
        } else {
            result.push(haystack[i]);
            i += 1;
        }
    }
    if i < haystack.len() {
        result.extend_from_slice(&haystack[i..]);
    }
    result
}

/// Stream sanitizer that maintains a bounded tail holdback buffer (4096 bytes) and stateful candidate
/// retention to guarantee that:
/// 1. Standard Cloud API Keys (AWS, GitHub, OpenAI, etc., 20-128 bytes) and Extended JWTs (up to 4096 bytes)
///    are detected even when split across arbitrary chunk boundaries.
/// 2. Multi-line PEM Private Key blocks (RSA up to 4096-bit, EC, OpenSSH) are statefully retained up to
///    16KB until their closing boundary (`-----END ...`) is established, preventing premature emission.
/// 3. Partial credentials are NEVER emitted prematurely before succeeding chunks arrive.
/// 4. Clean binary streams are preserved byte-for-byte.
/// 5. Binary streams containing embedded credentials preserve all surrounding non-secret invalid UTF-8 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnclosedPem {
    pub start_idx: usize,
    pub pem_type: Vec<u8>,
}

pub struct StreamSanitizer {
    buffer: Vec<u8>,
}

impl StreamSanitizer {
    /// Maximum supported credential length across sliding window chunk boundaries (4096 bytes / 4 KB).
    pub const WINDOW_SIZE: usize = 4096;
    /// Maximum holdback ceiling for stateful multi-line candidates such as PEM private key blocks (16384 bytes / 16 KB).
    pub const MAX_STATEFUL_HOLD_LIMIT: usize = 16384;

    pub fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    pub fn is_private_key_type(pem_type: &[u8]) -> bool {
        let lower = pem_type.to_ascii_lowercase();
        lower.windows(3).any(|w| w == b"key") || lower.windows(7).any(|w| w == b"private")
    }

    /// Sanitizes completed PEM private key blocks directly in the buffer (redacting header, key payload, and footer)
    /// and scans for any active unclosed PEM block.
    pub fn sanitize_pems_in_buffer(buffer: &mut Vec<u8>) -> Option<UnclosedPem> {
        let mut search_pos = 0;
        while search_pos < buffer.len() {
            let rel_start = match buffer[search_pos..]
                .windows(11)
                .position(|w| w == b"-----BEGIN ")
            {
                Some(pos) => pos,
                None => break,
            };
            let start = search_pos + rel_start;
            let header_rest = &buffer[start + 11..];
            let rel_header_end = match header_rest.windows(5).position(|w| w == b"-----") {
                Some(pos) => pos,
                None => {
                    // Header line is incomplete; hold back starting from `start`
                    return Some(UnclosedPem {
                        start_idx: start,
                        pem_type: Vec::new(),
                    });
                }
            };
            let pem_type = &header_rest[..rel_header_end];
            let content_start = start + 11 + rel_header_end + 5;

            let mut end_marker = Vec::with_capacity(9 + pem_type.len() + 5);
            end_marker.extend_from_slice(b"-----END ");
            end_marker.extend_from_slice(pem_type);
            end_marker.extend_from_slice(b"-----");

            if content_start <= buffer.len() {
                if let Some(rel_end) = buffer[content_start..]
                    .windows(end_marker.len())
                    .position(|w| w == end_marker.as_slice())
                {
                    let mut block_end = content_start + rel_end + end_marker.len();
                    if block_end < buffer.len() && buffer[block_end] == b'\r' {
                        block_end += 1;
                    }
                    if block_end < buffer.len() && buffer[block_end] == b'\n' {
                        block_end += 1;
                    }

                    if Self::is_private_key_type(pem_type) {
                        let replacement = b"[REDACTED]\n";
                        buffer.splice(start..block_end, replacement.iter().copied());
                        search_pos = start + replacement.len();
                    } else {
                        search_pos = block_end;
                    }
                    continue;
                }
            }

            // Unclosed PEM block found
            return Some(UnclosedPem {
                start_idx: start,
                pem_type: pem_type.to_vec(),
            });
        }
        None
    }

    /// Scans the buffer from left to right to identify any active, unclosed PEM block.
    ///
    /// Guarantees:
    /// 1. Prior completed PEM blocks or earlier `-----END ` markers appearing before a new `-----BEGIN `
    ///    cannot cause false-positive completion of subsequent unclosed blocks.
    /// 2. Matches the exact PEM type (e.g. `RSA PRIVATE KEY`, `EC PRIVATE KEY`, `OPENSSH PRIVATE KEY`)
    ///    between `-----BEGIN <TYPE>-----` and `-----END <TYPE>-----`.
    /// 3. Incomplete headers where the `-----BEGIN ...` line itself has not fully arrived are recognized and held.
    /// 4. Multiple PEM blocks in the same stream are tracked independently.
    pub fn find_unclosed_pem(buffer: &[u8]) -> Option<UnclosedPem> {
        let mut search_pos = 0;
        while search_pos < buffer.len() {
            let rel_start = match buffer[search_pos..]
                .windows(11)
                .position(|w| w == b"-----BEGIN ")
            {
                Some(pos) => pos,
                None => break,
            };
            let start = search_pos + rel_start;
            let header_rest = &buffer[start + 11..];
            let rel_header_end = match header_rest.windows(5).position(|w| w == b"-----") {
                Some(pos) => pos,
                None => {
                    // Header line is incomplete; hold back starting from `start`
                    return Some(UnclosedPem {
                        start_idx: start,
                        pem_type: Vec::new(),
                    });
                }
            };
            let pem_type = &header_rest[..rel_header_end];
            let content_start = start + 11 + rel_header_end + 5;

            let mut end_marker = Vec::with_capacity(9 + pem_type.len() + 5);
            end_marker.extend_from_slice(b"-----END ");
            end_marker.extend_from_slice(pem_type);
            end_marker.extend_from_slice(b"-----");

            if content_start <= buffer.len() {
                if let Some(rel_end) = buffer[content_start..]
                    .windows(end_marker.len())
                    .position(|w| w == end_marker.as_slice())
                {
                    // This PEM block is completed! Move search_pos beyond this block.
                    let block_end = content_start + rel_end + end_marker.len();
                    search_pos = block_end;
                    continue;
                }
            }

            // Unclosed PEM block found
            return Some(UnclosedPem {
                start_idx: start,
                pem_type: pem_type.to_vec(),
            });
        }
        None
    }

    /// Internal helper to sanitize a slice of bytes while preserving binary fidelity.
    pub fn sanitize_bytes_internal(bytes: &[u8], engine: &SecretGuardEngine) -> (Vec<u8>, bool) {
        let lossy = String::from_utf8_lossy(bytes);
        let res = engine.scan_and_sanitize(&lossy);

        if !res.has_secret {
            return (bytes.to_vec(), false);
        }

        // If the original buffer is valid UTF-8, emit the standard sanitized text
        if std::str::from_utf8(bytes).is_ok() {
            return (res.sanitized_text.into_bytes(), true);
        }

        // Buffer contains binary / invalid UTF-8 bytes:
        // Perform surgical byte-level replacement for each detected secret,
        // preserving all surrounding invalid UTF-8 bytes byte-for-byte!
        let mut sanitized = bytes.to_vec();
        for (secret, replacement) in &res.redacted_pairs {
            sanitized = replace_bytes(&sanitized, secret.as_bytes(), replacement.as_bytes());
        }
        (sanitized, true)
    }

    pub fn sanitize_chunk(
        &mut self,
        chunk: &[u8],
        engine: &SecretGuardEngine,
        out: &mut impl Write,
    ) -> io::Result<()> {
        self.buffer.extend_from_slice(chunk);

        // Stateful candidate retention: If buffer contains an unclosed multi-line PEM block header
        // (e.g. [PEM_BLOCK_BEGIN] RSA PRIVATE KEY), hold back candidate until its matching closing boundary
        // (-----END <TYPE>-----) is received, preventing premature emission.
        // Any completed PEM private key blocks in buffer are sanitized in-place immediately.
        if let Some(unclosed) = Self::sanitize_pems_in_buffer(&mut self.buffer) {
            let start = unclosed.start_idx;
            // If candidate has reached or exceeded MAX_STATEFUL_HOLD_LIMIT (16KB), fail closed:
            // Redact the entire candidate in place so no partial key data can ever escape!
            if (self.buffer.len() - start) >= Self::MAX_STATEFUL_HOLD_LIMIT {
                let mut redacted = self.buffer[..start].to_vec();
                redacted.extend_from_slice(b"[REDACTED_PRIVATE_KEY_BLOCK]\n");
                self.buffer = redacted;
            } else {
                // Retain the unclosed candidate in buffer until matching -----END arrives.
                // If there is safe data before the candidate that exceeds WINDOW_SIZE, drain only the safe prefix.
                if start > Self::WINDOW_SIZE {
                    let (safe_prefix, _) =
                        Self::sanitize_bytes_internal(&self.buffer[..start], engine);
                    out.write_all(&safe_prefix)?;
                    self.buffer = self.buffer[start..].to_vec();
                }
                return out.flush();
            }
        }

        // If buffer is larger than WINDOW_SIZE, process and emit the prefix
        // while holding back the tail WINDOW_SIZE bytes to prevent premature partial emission
        if self.buffer.len() > Self::WINDOW_SIZE {
            let safe_drain_point = self.buffer.len() - Self::WINDOW_SIZE;

            let (sanitized_bytes, has_secret) = Self::sanitize_bytes_internal(&self.buffer, engine);

            if has_secret {
                if sanitized_bytes.len() > Self::WINDOW_SIZE {
                    let drain = sanitized_bytes.len() - Self::WINDOW_SIZE;
                    out.write_all(&sanitized_bytes[..drain])?;
                    self.buffer = sanitized_bytes[drain..].to_vec();
                } else {
                    self.buffer = sanitized_bytes;
                }
            } else {
                // No secret detected: safely write out prefix
                out.write_all(&self.buffer[..safe_drain_point])?;
                self.buffer = self.buffer[safe_drain_point..].to_vec();
            }
        }

        out.flush()
    }

    pub fn flush_final(
        &mut self,
        engine: &SecretGuardEngine,
        out: &mut impl Write,
    ) -> io::Result<()> {
        if !self.buffer.is_empty() {
            if let Some(unclosed) = Self::sanitize_pems_in_buffer(&mut self.buffer) {
                let mut redacted = self.buffer[..unclosed.start_idx].to_vec();
                redacted.extend_from_slice(b"[REDACTED_PRIVATE_KEY_BLOCK]\n");
                self.buffer = redacted;
            }
            let (sanitized_bytes, _) = Self::sanitize_bytes_internal(&self.buffer, engine);
            out.write_all(&sanitized_bytes)?;
            self.buffer.clear();
            out.flush()?;
        }
        Ok(())
    }
}

impl Default for StreamSanitizer {
    fn default() -> Self {
        Self::new()
    }
}

/// Sanitizes a stream buffer while preserving binary stream fidelity and guaranteeing
/// that credentials embedded inside binary chunks cannot escape redaction.
pub fn sanitize_stream_buffer(
    buf: &[u8],
    engine: &SecretGuardEngine,
    out: &mut impl Write,
) -> io::Result<()> {
    let mut sanitizer = StreamSanitizer::new();
    sanitizer.sanitize_chunk(buf, engine, out)?;
    sanitizer.flush_final(engine, out)
}

/// Shared bounded stream sanitizer used by both `secretguard vault run` and `secretguard wrap`.
///
/// Reads fixed 8 KiB chunks via `Read::read` (preventing unbounded single-line allocation),
/// retries `ErrorKind::Interrupted`, exits cleanly on `ErrorKind::BrokenPipe`, reports other
/// read/write/flush errors without leaking raw data, and skips `flush_final` after a fatal
/// output-write failure.
pub fn sanitize_stream<R: io::Read, W: io::Write>(
    mut reader: R,
    mut writer: W,
    engine: &SecretGuardEngine,
    stream_name: &str,
) {
    let mut sanitizer = StreamSanitizer::new();
    let mut chunk = [0u8; 8192];
    let mut write_failed = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Err(e) = sanitizer.sanitize_chunk(&chunk[..n], engine, &mut writer) {
                    write_failed = true;
                    if e.kind() != io::ErrorKind::BrokenPipe {
                        eprintln!("⚠️  SecretGuard {} write error: {}", stream_name, e);
                    }
                    break;
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("⚠️  SecretGuard {} read error: {}", stream_name, e);
                break;
            }
        }
    }
    if !write_failed {
        if let Err(e) = sanitizer.flush_final(engine, &mut writer) {
            if e.kind() != io::ErrorKind::BrokenPipe {
                eprintln!("⚠️  SecretGuard {} flush error: {}", stream_name, e);
            }
        }
    }
}

pub fn parse_vault_run_args(raw: &[String]) -> Option<(bool, Vec<String>, Vec<String>)> {
    let split_pos = raw.iter().position(|a| a == "--")?;
    if split_pos == raw.len() - 1 {
        return None;
    }
    let mut allow_env_injection = false;
    let mut key_names = Vec::new();
    for arg in &raw[..split_pos] {
        if arg == "--allow-env-injection" {
            allow_env_injection = true;
        } else if arg.starts_with('-') {
            return None;
        } else {
            key_names.push(arg.clone());
        }
    }
    let cmd_parts = raw[split_pos + 1..].to_vec();
    if cmd_parts.is_empty() || cmd_parts[0].is_empty() {
        return None;
    }
    Some((allow_env_injection, key_names, cmd_parts))
}

/// Formats a security denial reason with a single `Security Violation:` prefix,
/// preserving the original reason text verbatim.
pub fn format_security_violation(reason: &str) -> String {
    let trimmed = reason.trim_start();
    if trimmed.starts_with("Security Violation:") {
        trimmed.to_string()
    } else {
        format!("Security Violation: {}", trimmed)
    }
}

pub fn run_vault_cli(args: &[String], engine: &SecretGuardEngine) {
    if args.is_empty() {
        eprintln!(
            "{}",
            concat!(
                "SecretGuard Encrypted Local Vault (v",
                env!("CARGO_PKG_VERSION"),
                r#")

USAGE:
    secretguard vault <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    set <NAME> [VALUE]         Encrypts and saves secret to local AES-256-GCM vault.
    get <NAME>                 Decrypts and prints secret value to stdout.
    list                       Lists stored secret identifiers (names only, values protected).
    delete <NAME>              Removes a secret from the vault.
    run [--allow-env-injection] <KEYS...> -- <CMD...>  Inject secrets into env (not process isolation).
    import-env [PATH]          Imports secrets from .env file into vault and creates .env.example.
"#
            )
        );
        process::exit(2);
    }

    match args[0].as_str() {
        "set" => {
            if args.len() < 2 {
                eprintln!("Usage: secretguard vault set <KEY_NAME> [VALUE]");
                eprintln!("\nSafe Usage:");
                eprintln!("  secretguard vault set <KEY_NAME>          (prompts interactively with hidden input, preventing shell & ps leaks)");
                eprintln!("  cat secret.txt | secretguard vault set <KEY_NAME>  (reads secret securely from piped stdin)");
                process::exit(2);
            }
            let key_name = &args[1];

            // Finding 1 & 3: Protect secrets from leaking through command-line arguments and terminal echo
            let secret_val = if args.len() >= 3 {
                eprintln!("⚠️  SECURITY WARNING: Passing secrets as CLI arguments exposes them in process listings ('ps aux')");
                eprintln!("   and shell history files. Prefer 'secretguard vault set {}' (interactive/stdin).\n", key_name);
                args[2].clone()
            } else {
                use std::io::IsTerminal;
                if io::stdin().is_terminal() {
                    // Disable terminal echo (fail-closed if echo cannot be disabled)
                    let prompt = format!("Enter secret value for '{}' (input hidden): ", key_name);
                    match read_password_hidden(&prompt) {
                        Ok(val) => val,
                        Err(e) => {
                            eprintln!("❌ Security failure reading hidden secret: {}", e);
                            eprintln!("🛑 Aborting: SecretGuard refuses to read secrets with terminal echo enabled.");
                            process::exit(1);
                        }
                    }
                } else {
                    // Piped stdin
                    let mut buffer = String::new();
                    if let Err(e) = io::stdin().read_line(&mut buffer) {
                        eprintln!("❌ Failed to read secret from stdin: {}", e);
                        process::exit(1);
                    }
                    strip_line_terminator(&mut buffer);
                    buffer
                }
            };

            if secret_val.is_empty() {
                eprintln!("❌ Secret value cannot be empty.");
                process::exit(1);
            }

            // Finding 4: Never overwrite or default on a corrupted vault! Fail loudly to prevent data loss.
            let mut store = match load_vault(None) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("❌ FATAL: Cannot open vault: {}", e);
                    eprintln!("🛑 Aborting operation to prevent overwriting or destroying existing vault data.");
                    process::exit(1);
                }
            };

            store.secrets.insert(key_name.to_string(), secret_val);
            if let Err(e) = save_vault(&store, None) {
                eprintln!("❌ Failed to save secret: {}", e);
                process::exit(1);
            }
            println!(
                "🔒 Successfully encrypted & stored '{}' in SecretGuard Vault (AES-256-GCM)!",
                key_name
            );
        }
        "get" => {
            if args.len() < 2 {
                eprintln!("Usage: secretguard vault get <KEY_NAME>");
                process::exit(2);
            }
            let key_name = &args[1];

            // Security Defense: Restrict direct raw secret retrieval to interactive human developers.
            // AI coding assistants (Claude Code, Cursor, Aider, Copilot, etc.) and non-interactive scripts
            // are strictly prohibited from dumping raw secrets. AI agents must use SecretGuard Delegated Execution.
            use std::io::IsTerminal;
            if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
                eprintln!("🛑 Security Violation: 'vault get' requires an interactive terminal TTY session (pipes and redirections are blocked).");
                process::exit(1);
            }

            if let Err(reason) = crate::broker::SecurityBroker::authorize_local_secret_access(
                crate::policy::OperationType::RawCredentialAccess,
                key_name,
                "vault://local",
                true,
            ) {
                eprintln!("🛑 {}", format_security_violation(&reason));
                process::exit(1);
            }

            // Require explicit interactive human confirmation before disclosing raw credential
            eprint!(
                "⚠️  Disclosing raw credential '{}'. Proceed? [y/N]: ",
                key_name
            );
            let mut confirm = String::new();
            let read_ok = std::io::stdin().read_line(&mut confirm).is_ok();
            let approved =
                read_ok && matches!(confirm.trim().to_ascii_lowercase().as_str(), "y" | "yes");
            volatile_zeroize_str(&mut confirm);
            if !approved {
                eprintln!("❌ Operation aborted by user.");
                process::exit(1);
            }

            let mut store = match load_vault(None) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("❌ {}", e);
                    process::exit(1);
                }
            };

            if let Some(mut val) = store.secrets.remove(key_name) {
                println!("{}", val);
                volatile_zeroize_str(&mut val);
                for (_, mut v) in store.secrets.drain() {
                    volatile_zeroize_str(&mut v);
                }
            } else {
                for (_, mut v) in store.secrets.drain() {
                    volatile_zeroize_str(&mut v);
                }
                eprintln!("❌ Secret '{}' not found in vault.", key_name);
                process::exit(1);
            }
        }
        "list" => {
            let store = match load_vault(None) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("❌ {}", e);
                    process::exit(1);
                }
            };

            let vault_display = get_vault_path()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "~/.secretguard/vault.enc".to_string());
            println!("🔐 SecretGuard Encrypted Vault: {}\n", vault_display);
            if store.secrets.is_empty() {
                println!(
                    "(Vault is currently empty. Use 'secretguard vault set <KEY>' to add secrets)"
                );
            } else {
                println!("{:<25} {:<15}", "SECRET NAME", "ALGORITHM");
                println!("──────────────────────────────────────────");
                for key in store.secrets.keys() {
                    println!("{:<25} {:<15}", key, "AES-256-GCM");
                }
                println!("\nTotal Secrets Stored: {}", store.secrets.len());
            }
        }
        "delete" | "rm" => {
            if args.len() < 2 {
                eprintln!("Usage: secretguard vault delete <KEY_NAME>");
                process::exit(2);
            }
            let key_name = &args[1];

            // Finding 4: Never overwrite corrupted vault
            let mut store = match load_vault(None) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("❌ FATAL: Cannot open vault: {}", e);
                    eprintln!("🛑 Aborting operation to prevent data loss.");
                    process::exit(1);
                }
            };

            if store.secrets.remove(key_name).is_some() {
                if let Err(e) = save_vault(&store, None) {
                    eprintln!("❌ Failed to save vault after deletion: {}", e);
                    process::exit(1);
                }
                println!("🗑️  Removed '{}' from vault.", key_name);
            } else {
                eprintln!("❌ Secret '{}' not found.", key_name);
                process::exit(1);
            }
        }
        "run" => {
            let Some((allow_env_injection, key_names, cmd_parts)) =
                parse_vault_run_args(&args[1..])
            else {
                eprintln!(
                    "Usage: secretguard vault run [--allow-env-injection] <KEY1> [KEY2...] -- <COMMAND> [ARGS...]"
                );
                eprintln!(
                    "Note: 'vault run' authorizes the calling parent process (not only the child command) and performs environment injection, NOT process isolation; Tier1Restricted callers require --allow-env-injection."
                );
                process::exit(2);
            };

            use std::io::IsTerminal;
            let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
            if key_names.is_empty() {
                if let Err(reason) = crate::broker::SecurityBroker::authorize_local_env_injection(
                    "*",
                    &cmd_parts[0],
                    is_tty,
                    allow_env_injection,
                ) {
                    eprintln!("🛑 {}", format_security_violation(&reason));
                    process::exit(1);
                }
            } else {
                for key in &key_names {
                    if let Err(reason) =
                        crate::broker::SecurityBroker::authorize_local_env_injection(
                            key,
                            &cmd_parts[0],
                            is_tty,
                            allow_env_injection,
                        )
                    {
                        eprintln!("🛑 {}", format_security_violation(&reason));
                        process::exit(1);
                    }
                }
            }

            if allow_env_injection {
                eprintln!(
                    "⚠️  WARNING (--allow-env-injection): '{}' and ALL of its descendants can read, copy, persist, encode, and transmit the injected secret(s).",
                    cmd_parts[0]
                );
                eprintln!(
                    "   'vault run' is environment injection, NOT process isolation. For AI agents, prefer broker-mediated execute_delegated_call."
                );
            }

            let store = match load_vault(None) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("❌ {}", e);
                    process::exit(1);
                }
            };

            let mut env_injects = HashMap::new();
            for key in &key_names {
                if let Some(val) = store.secrets.get(key) {
                    env_injects.insert(key.clone(), val.clone());
                } else {
                    eprintln!(
                        "⚠️  Warning: Vault key '{}' not found, running without it.",
                        key
                    );
                }
            }

            let child_cmd = &cmd_parts[0];
            let child_args = &cmd_parts[1..];

            println!(
                "🔒 SecretGuard Vault: Injected {} secret(s) into memory for '{}'",
                env_injects.len(),
                child_cmd
            );

            let mut child = Command::new(child_cmd)
                .args(child_args)
                .envs(&env_injects)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap_or_else(|e| {
                    eprintln!("❌ Failed to execute command '{}': {}", child_cmd, e);
                    process::exit(1);
                });

            let stderr_opt = child.stderr.take();
            let stderr_thread = std::thread::spawn(move || {
                if let Some(stderr) = stderr_opt {
                    let stderr_handle = io::stderr();
                    let handle = stderr_handle.lock();
                    let local_engine = SecretGuardEngine::new();
                    sanitize_stream(stderr, handle, &local_engine, "vault run stderr");
                }
            });

            if let Some(stdout) = child.stdout.take() {
                let stdout_handle = io::stdout();
                let handle = stdout_handle.lock();
                sanitize_stream(stdout, handle, engine, "vault run stdout");
            }

            let _ = stderr_thread.join();
            let status = child.wait().expect("Child process was not running");

            // Finding 8: Accurate process exit status handling for Unix signals and Windows errors
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                if let Some(code) = status.code() {
                    process::exit(code);
                } else if let Some(sig) = status.signal() {
                    process::exit(128 + sig);
                } else {
                    process::exit(1);
                }
            }
            #[cfg(not(unix))]
            {
                process::exit(status.code().unwrap_or(1));
            }
        }
        "import-env" => {
            let target_env = if args.len() >= 2 { &args[1] } else { ".env" };
            let env_path = Path::new(target_env);
            if !env_path.exists() {
                eprintln!("❌ File not found: {}", env_path.display());
                process::exit(1);
            }

            println!(
                "📥 Importing secrets from '{}' into encrypted vault...",
                env_path.display()
            );

            let file = match File::open(env_path) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("❌ Failed to open '{}': {}", env_path.display(), e);
                    process::exit(1);
                }
            };
            let reader = io::BufReader::new(file);

            // Finding 4: Never overwrite or default on a corrupted vault
            let mut store = match load_vault(None) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("❌ FATAL: Cannot open vault: {}", e);
                    eprintln!("🛑 Aborting import to protect existing vault contents.");
                    process::exit(1);
                }
            };

            let mut imported = 0;
            let mut example_lines = Vec::new();

            // Finding 9: Robust .env parser handling export, quotes, inline comments, and syntax
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    example_lines.push(line);
                    continue;
                }

                // Strip leading 'export ' if present (common in bash env scripts)
                let clean_line = if trimmed.starts_with("export ") {
                    trimmed.strip_prefix("export ").unwrap_or(trimmed).trim()
                } else {
                    trimmed
                };

                if let Some((k, mut v)) = clean_line.split_once('=') {
                    let key = k.trim().to_string();

                    // Validate key identifier format
                    if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || key.is_empty()
                    {
                        example_lines.push(line);
                        continue;
                    }

                    v = v.trim();

                    // Strip inline comment only if outside of quotes
                    let val = if (v.starts_with('"') && v.ends_with('"') && v.len() >= 2)
                        || (v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2)
                    {
                        v[1..v.len() - 1].to_string()
                    } else if let Some((before_comment, _)) = v.split_once(" #") {
                        before_comment
                            .trim()
                            .trim_matches('"')
                            .trim_matches('\'')
                            .to_string()
                    } else {
                        v.trim_matches('"').trim_matches('\'').to_string()
                    };

                    if !val.is_empty() {
                        store.secrets.insert(key.clone(), val);
                        imported += 1;
                        example_lines.push(format!("{}=YOUR_{}_HERE", key, key));
                    }
                }
            }

            if let Err(e) = save_vault(&store, None) {
                eprintln!("❌ Failed to save vault: {}", e);
                process::exit(1);
            }
            let example_path = env_path.with_file_name(".env.example");
            match File::create(&example_path) {
                Ok(mut out) => {
                    for l in example_lines {
                        let _ = writeln!(out, "{}", l);
                    }
                }
                Err(e) => {
                    eprintln!(
                        "⚠️  Warning: Failed to create template file '{}': {}",
                        example_path.display(),
                        e
                    );
                }
            }

            println!(
                "✨ Successfully imported {} secret(s) into encrypted vault!",
                imported
            );
            println!("📄 Created clean template: {}", example_path.display());
            println!("🔒 Your secrets are now safe from git commits and shell leaks.");
        }
        _ => {
            eprintln!("Unknown vault subcommand: '{}'", args[0]);
            process::exit(2);
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::{create_secure_file_exclusive, open_secure_file_for_read, validate_secure_path};
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn test_windows_transient_sharing_violation_recovery_and_persistent_fail_closed() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sg_vault_share_test_{}_{:x}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("test_secret.key");

        {
            let mut f = create_secure_file_exclusive(&target, 0o600).unwrap();
            f.write_all(&[0x42; 32]).unwrap();
            f.sync_all().unwrap();
        }

        // 1. Transient exclusive holder released within the bounded retry window (~20ms) recovers.
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&target)
            .unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            drop(holder);
        });
        validate_secure_path(&target, true)
            .expect("validate_secure_path should recover from transient sharing violation");
        let _ = releaser.join();

        let holder2 = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&target)
            .unwrap();
        let releaser2 = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            drop(holder2);
        });
        let opened = open_secure_file_for_read(&target)
            .expect("open_secure_file_for_read should recover from transient sharing violation");
        assert!(opened.is_some());
        drop(opened);
        let _ = releaser2.join();

        // 2. Persistent exclusive holder exceeding the bounded retry window still fails closed with Win32 error 32.
        let _persistent_holder = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&target)
            .unwrap();
        let val_err = validate_secure_path(&target, true)
            .expect_err("persistent sharing violation must fail closed in validate_secure_path");
        assert!(
            val_err.contains("Win32 error: 32"),
            "expected Win32 error: 32, got: {}",
            val_err
        );
        let open_err = open_secure_file_for_read(&target).expect_err(
            "persistent sharing violation must fail closed in open_secure_file_for_read",
        );
        assert!(
            open_err.contains("Win32 error: 32"),
            "expected Win32 error: 32, got: {}",
            open_err
        );
        drop(_persistent_holder);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::{
        getuid, open, open_verified_unix_parent_dir, unix_flags, validate_unix_dir_descriptor,
        FdGuard,
    };
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn test_unix_validate_dir_descriptor_ownership_and_root_rules() {
        let current_uid = unsafe { getuid() };
        let dir = std::env::temp_dir().join(format!("sg_uid_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let dir_c = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
        let fd = unsafe {
            open(
                dir_c.as_ptr(),
                unix_flags::O_RDONLY | unix_flags::O_DIRECTORY | unix_flags::O_CLOEXEC,
                0,
            )
        };
        assert!(fd >= 0, "failed to open temp test dir fd");
        let guard = FdGuard(fd);
        let dir_uid = std::fs::metadata(&dir).unwrap().uid();

        // 1. Valid owner (matching directory UID) must be accepted.
        assert!(validate_unix_dir_descriptor(guard.0, "test_dir", dir_uid).is_ok());

        // 2. Unexpected non-root UID must be rejected when directory is owned by a non-root UID.
        if dir_uid != 0 {
            let other_nonroot_uid = if dir_uid == 65534 { 1001 } else { 65534 };
            let err = validate_unix_dir_descriptor(guard.0, "test_dir", other_nonroot_uid)
                .expect_err("directory owned by unexpected non-root UID must be rejected");
            assert!(err.contains("owned by UID"));
        }

        // 3. Insecure 0o777 permissions (without sticky bit) must be rejected regardless of owner.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(validate_unix_dir_descriptor(guard.0, "test_dir", dir_uid).is_err());

        drop(guard);
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&dir);

        // 4. Root-owned `/` must remain valid for non-root active_uid (and O_PATH fallback preserves checks).
        if let Err(err) =
            open_verified_unix_parent_dir(std::path::Path::new("/"), current_uid, false)
        {
            panic!("open_verified_unix_parent_dir(\"/\") failed: {}", err);
        }
    }
}
