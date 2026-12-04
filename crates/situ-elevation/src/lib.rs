//! One OS authorization binds an ordered, immutable plan. Only flat private data
//! files in a fixed administrator-provisioned directory are supported. Never
//! configure privileged consumers to execute or interpret these data files.
//! All writers of this directory must participate in the worker lock. A socket
//! failure after dispatch requires reinspection; it does not imply rollback.
//! A private JSON, JSONC or TOML patch names up to 32 disjoint field paths in one
//! existing document (128 KiB maximum). Each field has its own expected digest.
//! Readiness checks all preimages before any dispatch; publication reads the
//! pinned file again, preserves unrelated fields, and checks the full preimage.

//! Linux: install the non-setuid worker at `/usr/bin/situ-elevation-worker`.
//! macOS: install it at `/private/etc/situ/bin/situ-elevation-worker`; the
//! worker and checked ancestors must be root-owned on local APFS, with no
//! extended ACL or group/other write access. Both use the system sudo and
//! accept direct children of `/etc/situ/managed` (macOS: physical /private/etc).
//! Windows: provision the local NTFS system volume on C:, with an
//! administrator-controlled `C:\SituProtected\bin` containing only the worker
//! EXE and a separate `C:\SituProtected\managed`. Private files must match
//! `O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)`. No directory or worker is installed by
//! this API. Plans return only length and BLAKE3, never privileged file bytes.

#![deny(unsafe_code)]
use std::{io, path::PathBuf};

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "unix.rs"]
mod backend;
#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "windows.rs"]
mod backend;
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod darwin;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod plan;
#[cfg(windows)]
pub mod registry;

/// A single flat data target. Create requires absence; replace requires a
/// private regular file with the exact approved digest. Neither follows links.
pub enum Operation {
    /// One typed edit of the fixed machine data key, never an arbitrary registry path.
    #[cfg(windows)]
    MachineDword {
        name: String,
        op_id: [u8; 32],
        expected: [u8; 32],
        desired: Option<u32>,
    },
    /// Change only the approved fields in an existing private document.
    PatchPrivateFields {
        path: PathBuf,
        format: FieldFormat,
        fields: Vec<JsonField>,
    },
    /// Edit only explicitly marked regions of an existing private text document.
    PatchPrivateBlocks {
        path: PathBuf,
        blocks: Vec<TextBlock>,
    },
    CreatePrivateFile {
        path: PathBuf,
        bytes: Vec<u8>,
    },
    ReplacePrivateFile {
        path: PathBuf,
        expected_blake3: [u8; 32],
        bytes: Vec<u8>,
    },
    InspectPrivateFile {
        path: PathBuf,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TextBlock {
    pub prefix: String,
    pub marker: String,
    pub expected: [u8; 32],
    pub change: BlockChange,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub enum BlockChange {
    Set(String),
    Remove,
}

#[derive(Clone, Copy)]
pub enum FieldFormat {
    Json,
    Jsonc,
    Toml,
}

/// A semantic preimage, not the digest of the entire document.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonField {
    pub path: Vec<String>,
    pub expected: [u8; 32],
    pub change: JsonChange,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub enum JsonChange {
    Set(serde_json::Value),
    Unset,
}

/// Only private, single-link regular files are attested (Unix: root, 0600).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileState {
    #[cfg(windows)]
    MachineIntent {
        op_id: [u8; 32],
        verified: bool,
    },
    Absent,
    PrivateFile {
        len: u64,
        blake3: [u8; 32],
    },
}

/// Owns one worker. This handle cannot be cloned or extended after consent.
pub struct Session {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    inner: backend::Client,
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    never: std::convert::Infallible,
}

// Only stage identifiers and numeric system errors cross the diagnostic boundary.
#[derive(Debug)]
struct AuthStage(&'static str, Option<i32>);

impl std::fmt::Display for AuthStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for AuthStage {}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn at(stage: &'static str) -> impl FnOnce(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), AuthStage(stage, e.raw_os_error()))
}

/// Safe fields for an authorization failure event; never includes plan or IPC data.
pub fn authorization_failure(e: &io::Error) -> (&'static str, Option<i32>) {
    e.get_ref()
        .and_then(|cause| cause.downcast_ref::<AuthStage>())
        .map_or(("authorize", e.raw_os_error()), |s| (s.0, s.1))
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "E_ELEVATION_REQUIRED: restricted elevation policy denied",
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "E_ELEVATION_REQUIRED: restricted elevation is unavailable on this platform",
    )
}

/// Pure policy check for preflight. Returns the wire spelling for a flat managed
/// data path. This does not inspect the filesystem or request OS authorization.
pub fn managed_target(path: &std::path::Path) -> io::Result<PathBuf> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        plan::target(path)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = path;
        Err(unavailable())
    }
}

impl Session {
    /// Apply phase only: the caller must already hold its writer lock and have
    /// verified the user's approval of these exact operations. This may prompt
    /// through the OS. An isolated home must never prompt or touch host IPC.
    pub fn authorize(operations: Vec<Operation>, isolated_home: bool) -> io::Result<Self> {
        if isolated_home {
            return Err(denied());
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            Ok(Self {
                inner: backend::Client::authorize(operations)?,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = operations;
            Err(unavailable())
        }
    }

    /// Re-read the next approved target, without consuming the operation.
    pub fn inspect_next(&mut self) -> io::Result<FileState> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            self.inner.request(false)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            match self.never {}
        }
    }

    /// Dispatch exactly one operation in original order. Any I/O failure after
    /// dispatch means outcome unknown; reconcile before attempting a new plan.
    pub fn apply_next(&mut self) -> io::Result<FileState> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            self.inner.request(true)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            match self.never {}
        }
    }
}

/// Dedicated worker process entry point; never fall through to the normal CLI.
#[doc(hidden)]
pub fn worker_main() -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        backend::worker_main()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Err(unavailable())
    }
}
