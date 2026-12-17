//! Linux descriptor-confined, read-only evidence access.
//!
//! The configured root is opened once without following a symlink. Each
//! resource is opened relative to that directory descriptor with openat2 and
//! RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS. There is no
//! path-based fallback: kernels without openat2 fail closed.
//!
//! The raw syscall number below is verified for x86_64, aarch64, and riscv64.
//! Other Linux architectures are rejected at compile time rather than risking
//! an incorrect syscall invocation.
//! This module does not execute connectors or perform network/mutation work.
//! The caller supplies an authorization hook that must re-check the live
//! lease, fencing token, approval binding, grant, and revocation state before
//! each open and again immediately before reading bytes.

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
compile_error!("confined evidence reader supports Linux x86_64, aarch64, and riscv64 only");

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        ffi::{CString, c_long, c_void},
        future::Future,
        pin::Pin,
        fs::{File, OpenOptions},
        io::Read,
        os::fd::{AsRawFd, FromRawFd},
        os::unix::fs::OpenOptionsExt,
        path::Path,
    };

    use crate::read_only_evidence_worker::{EvidenceReadPolicy, SanitizedEvidence, sanitize_evidence,
        validate_relative_resource_path};

    const SYS_OPENAT2: c_long = 437;
    const O_RDONLY: i32 = 0;
    const O_CLOEXEC: i32 = 0o2000000;
    const O_NOFOLLOW: i32 = 0o400000;
    const O_DIRECTORY: i32 = 0o200000;
    const O_NONBLOCK: i32 = 0o4000;
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    unsafe extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
    }

    /// Authorization must query trusted server/database state, not caller GUCs.
    /// Implementations should verify session identity, current lease and
    /// fencing token, exact approval/digest binding, and grant non-revocation.
    pub trait ReadAuthorization: Send + Sync {
        fn revalidate_before_access<'a>(
            &'a self,
            resource_path: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
    }

    pub struct ConfinedEvidenceReader {
        root: File,
        policy: EvidenceReadPolicy,
    }

    impl ConfinedEvidenceReader {
        /// Open an administrator-configured absolute allowlisted root without
        /// following symlinks in *any* path component. Pin the resulting
        /// directory descriptor; later reads are resolved beneath this fd.
        pub fn open(root: impl AsRef<Path>, policy: EvidenceReadPolicy) -> Result<Self, String> {
            let root_path = root.as_ref();
            if !root_path.is_absolute() {
                return Err("allowlisted evidence root must be an absolute path".into());
            }
            let relative_root = root_path.strip_prefix("/").map_err(|e| e.to_string())?;
            if relative_root.as_os_str().is_empty() {
                return Err("filesystem root cannot be used as an evidence root".into());
            }
            let root_c = CString::new(relative_root.as_os_str().as_encoded_bytes())
                .map_err(|_| "allowlisted evidence root contains NUL".to_owned())?;
            let filesystem_root = OpenOptions::new()
                .read(true)
                .custom_flags(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                .open("/")
                .map_err(|e| format!("open filesystem root: {e}"))?;
            let how = OpenHow {
                flags: (O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW) as u64,
                mode: 0,
                resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
            };
            // SAFETY: filesystem_root is a live directory fd, root_c is
            // NUL-terminated, and OpenHow matches the openat2 ABI.
            let fd = unsafe {
                syscall(
                    SYS_OPENAT2,
                    filesystem_root.as_raw_fd(),
                    root_c.as_ptr(),
                    &how as *const OpenHow as *const c_void,
                    std::mem::size_of::<OpenHow>(),
                )
            };
            if fd < 0 {
                return Err(format!(
                    "open allowlisted root failed (openat2 required; no fallback): {}",
                    std::io::Error::last_os_error()
                ));
            }
            // SAFETY: successful openat2 returned a new owned descriptor.
            let root = unsafe { File::from_raw_fd(fd as i32) };
            if !root.metadata().map_err(|e| e.to_string())?.is_dir() {
                return Err("allowlisted evidence root is not a directory".into());
            }
            Ok(Self { root, policy })
        }

        /// Read one regular file beneath the pinned root. Both the kernel
        /// resolution policy and the post-open file-type/size checks are
        /// mandatory; no symlink or magic-link traversal is permitted.
        pub async fn read<A: ReadAuthorization>(
            &self,
            relative_path: &str,
            authorization: &A,
        ) -> Result<SanitizedEvidence, String> {
            validate_relative_resource_path(relative_path).map_err(str::to_owned)?;
            let path = CString::new(relative_path)
                .map_err(|_| "resource path contains NUL".to_owned())?;

            authorization.revalidate_before_access(relative_path).await?;
            let how = OpenHow {
                flags: (O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK) as u64,
                mode: 0,
                resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
            };
            // SAFETY: root is a live directory fd; path is NUL-terminated;
            // OpenHow has the kernel-defined open_how layout and size.
            let fd = unsafe {
                syscall(
                    SYS_OPENAT2,
                    self.root.as_raw_fd(),
                    path.as_ptr(),
                    &how as *const OpenHow as *const c_void,
                    std::mem::size_of::<OpenHow>(),
                )
            };
            if fd < 0 {
                return Err(format!(
                    "confined open failed (openat2 required; no fallback): {}",
                    std::io::Error::last_os_error()
                ));
            }

            // SAFETY: successful openat2 returned a new owned file descriptor.
            let mut file = unsafe { File::from_raw_fd(fd as i32) };
            let metadata = file.metadata().map_err(|e| e.to_string())?;
            if !metadata.is_file() {
                return Err("evidence resource must be a regular file".into());
            }
            if metadata.len() > self.policy.max_input_bytes as u64 {
                return Err("evidence exceeds configured input byte limit".into());
            }

            // Revalidate as close as possible to the actual byte read. The
            // filesystem read and a later network side effect are not atomic
            // with this authorization check.
            authorization.revalidate_before_access(relative_path).await?;
            let mut bytes = Vec::with_capacity(
                metadata.len().min(self.policy.max_input_bytes as u64) as usize,
            );
            file.take(self.policy.max_input_bytes as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| format!("bounded evidence read failed: {e}"))?;
            if bytes.len() > self.policy.max_input_bytes {
                return Err("evidence grew beyond configured input byte limit".into());
            }
            sanitize_evidence(&bytes, &self.policy).map_err(str::to_owned)
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{ConfinedEvidenceReader, ReadAuthorization};

#[cfg(not(target_os = "linux"))]
compile_error!("confined evidence reader currently requires Linux openat2; refusing an unsafe fallback");

#[cfg(all(test, target_os = "linux"))]
mod confined_tests {
    use super::*;
    use crate::read_only_evidence_worker::EvidenceReadPolicy;
    use std::{fs, future::Future, pin::Pin, path::PathBuf, sync::atomic::{AtomicUsize, Ordering}};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct Permit;
    impl ReadAuthorization for Permit {
        fn revalidate_before_access<'a>(&'a self, _resource_path: &'a str) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn temp_root() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "snarg-confined-evidence-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    #[tokio::test]
    async fn reads_regular_file_beneath_pinned_root_and_sanitizes_it() {
        let root = temp_root();
        fs::write(root.join("evidence.txt"), "status=ok\napi_key=hidden\n").unwrap();
        let reader = ConfinedEvidenceReader::open(&root, EvidenceReadPolicy::default()).unwrap();
        let result = reader.read("evidence.txt", &Permit).await.unwrap();
        assert!(result.sanitized_text.contains("status=ok"));
        assert!(!result.sanitized_text.contains("hidden"));
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn rejects_symlink_escape_and_symlinked_root() {
        use std::os::unix::fs::symlink;
        let root = temp_root();
        let outside = root.with_extension("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "not for this connector").unwrap();
        symlink(outside.join("secret.txt"), root.join("escape.txt")).unwrap();
        let reader = ConfinedEvidenceReader::open(&root, EvidenceReadPolicy::default()).unwrap();
        assert!(reader.read("escape.txt", &Permit).await.is_err());
        let linked_root = root.with_extension("linked");
        symlink(&root, &linked_root).unwrap();
        assert!(ConfinedEvidenceReader::open(&linked_root, EvidenceReadPolicy::default()).is_err());

        // A symlink in a parent component must also fail closed.
        let parent = root.with_extension("parent");
        fs::create_dir(&parent).unwrap();
        let nested = parent.join("nested");
        fs::create_dir(&nested).unwrap();
        let parent_link = root.with_extension("parent-link");
        symlink(&parent, &parent_link).unwrap();
        assert!(ConfinedEvidenceReader::open(parent_link.join("nested"), EvidenceReadPolicy::default()).is_err());
        fs::remove_file(parent_link).unwrap();
        fs::remove_dir_all(parent).unwrap();

        fs::remove_file(linked_root).unwrap();
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[tokio::test]
    async fn revalidates_authorization_before_open_and_before_read() {
        struct DenySecond(std::sync::atomic::AtomicUsize);
        impl ReadAuthorization for DenySecond {
            fn revalidate_before_access<'a>(&'a self, _resource_path: &'a str) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(async move {
                    if self.0.fetch_add(1, Ordering::SeqCst) == 1 {
                        Err("grant revoked".into())
                    } else { Ok(()) }
                })
            }
        }
        let root = temp_root();
        fs::write(root.join("evidence.txt"), "safe").unwrap();
        let reader = ConfinedEvidenceReader::open(&root, EvidenceReadPolicy::default()).unwrap();
        let auth = DenySecond(AtomicUsize::new(0));
        assert_eq!(reader.read("evidence.txt", &auth).await.unwrap_err(), "grant revoked");
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn rejects_oversized_file_before_reading() {
        let root = temp_root();
        fs::write(root.join("large.txt"), "12345").unwrap();
        let policy = EvidenceReadPolicy { max_input_bytes: 4, max_output_bytes: 4 };
        let reader = ConfinedEvidenceReader::open(&root, policy).unwrap();
        assert!(reader.read("large.txt", &Permit).await.is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
