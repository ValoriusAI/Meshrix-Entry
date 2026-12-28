use std::io::Read;
use std::path::PathBuf;

use clap::{Args, ValueEnum};
use zeroize::Zeroizing;

use crate::error::{entry_error, Result};
use crate::managed::config::default_data_dir;
use crate::private_fs::open_owned_file;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Custody {
    Auto,
    File,
}

#[derive(Args)]
pub struct Bootstrap {
    /// Managed state directory (default: platform config directory).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Custody backend. File custody requires --custody-secret-file.
    #[arg(long, global = true, value_enum, default_value = "auto")]
    custody: Custody,
    /// Private file containing the 64-hex wrap key for file custody.
    #[arg(long, global = true, value_name = "PATH")]
    custody_secret_file: Option<PathBuf>,
    // Existing launchers can supply the original flag. New launchers pass only a key path.
    #[arg(
        long,
        global = true,
        hide = true,
        conflicts_with = "custody_secret_file"
    )]
    custody_secret: Option<String>,
}

impl Bootstrap {
    pub fn data_dir(&self) -> Result<PathBuf> {
        self.data_dir
            .clone()
            .or_else(default_data_dir)
            .ok_or_else(|| {
                entry_error(
                    "data_dir_missing",
                    "No platform directory available; pass --data-dir.",
                )
            })
    }

    pub fn has_explicit_data_dir(&self) -> bool {
        self.data_dir.is_some()
    }

    pub fn wrap_secret(&self) -> Result<Option<[u8; 32]>> {
        if let Some(secret) = &self.custody_secret {
            if self.custody == Custody::File {
                return decode_key(secret.trim()).map(Some);
            }
            return Err(entry_error(
                "custody_options_invalid",
                "A wrap key requires --custody file.",
            ));
        }
        let path = match (self.custody, &self.custody_secret_file) {
            (Custody::Auto, None) => return Ok(None),
            (Custody::File, Some(path)) => path,
            _ => {
                return Err(entry_error(
                    "custody_options_invalid",
                    "Use --custody file and --custody-secret-file together.",
                ))
            }
        };
        let invalid = || {
            entry_error(
                "custody_secret_invalid",
                "Expected a private custody key file containing 64 hexadecimal characters.",
            )
        };
        if !path.symlink_metadata().is_ok_and(|meta| meta.is_file()) {
            return Err(invalid());
        }
        let file = open_owned_file(path).map_err(|_| invalid())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = file.metadata().map_err(|_| invalid())?;
            // SAFETY: `geteuid` is thread-safe and takes no pointers.
            #[allow(unsafe_code)]
            let euid = unsafe { libc::geteuid() };
            if metadata.mode() & 0o077 != 0 || metadata.uid() != euid {
                return Err(invalid());
            }
        }
        let mut input = Zeroizing::new(String::new());
        file.take(67)
            .read_to_string(&mut input)
            .map_err(|_| invalid())?;
        let raw = input
            .strip_suffix("\r\n")
            .or_else(|| input.strip_suffix('\n'))
            .unwrap_or(&input);
        decode_key(raw).map(Some)
    }
}

fn decode_key(raw: &str) -> Result<[u8; 32]> {
    let invalid = || {
        entry_error(
            "custody_secret_invalid",
            "Expected 64 hexadecimal characters.",
        )
    };
    if raw.len() != 64 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut key = [0; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[2 * index..2 * index + 2], 16).map_err(|_| invalid())?;
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_custody_requires_an_explicit_private_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        let mut options = Bootstrap {
            data_dir: None,
            custody: Custody::Auto,
            custody_secret_file: None,
            custody_secret: None,
        };
        assert!(options.wrap_secret().unwrap().is_none());
        options.custody_secret_file = Some(path.clone());
        assert!(options.wrap_secret().is_err());
        options.custody = Custody::File;
        assert!(options.wrap_secret().is_err());
        for input in [
            String::new(),
            "+1".repeat(32),
            "aa".repeat(33),
            "aa".repeat(31),
        ] {
            crate::private_fs::atomic_write(&path, input.as_bytes()).unwrap();
            assert!(options.wrap_secret().is_err());
        }
        let key = format!("{}\r\n", "ab".repeat(32));
        crate::private_fs::atomic_write(&path, key.as_bytes()).unwrap();
        assert_eq!(options.wrap_secret().unwrap(), Some([0xab; 32]));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(options.wrap_secret().is_err());
        }
    }
}
