//! Encrypted store for provider API keys.
//!
//! Keys are kept in a per-user file (`keys.enc`) encrypted with
//! XChaCha20-Poly1305, so they never sit in plaintext in a config file, a shell
//! history, a backup or a git repo. The content key is protected in one of two
//! ways:
//!
//! * **machine key (default)** — a random 32-byte key in a sibling `master.key`
//!   file with `0600` permissions. This keeps keys safe at rest from casual
//!   exposure; it does not defend against an attacker who can already read your
//!   user's files.
//! * **passphrase** — if `SPIDERFOOTPLUS_KEYS_PASSPHRASE` is set, the content key is
//!   derived from it with Argon2id and no master key is written, so the store is
//!   useless without the passphrase.
//!
//! On-disk layout: `b"BSK1" | mode(1) | salt(16) | nonce(24) | ciphertext`.

use crate::GlobalConfig;
use anyhow::{anyhow, ensure, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 4] = b"BSK1";
const MODE_MACHINE: u8 = 0;
const MODE_PASSPHRASE: u8 = 1;
const HEADER: usize = 4 + 1 + 16 + 24;

/// An open key store. Mutating methods persist immediately.
pub struct Keystore {
    path: PathBuf,
    keyfile: PathBuf,
    data: BTreeMap<String, String>,
}

/// Names the store uses for its own secrets rather than a module's API key:
/// the Spiderfootplus Cloud token and the `serve` API token.
pub const RESERVED: &[&str] = &[crate::cloud::KEY_NAME, SERVE_TOKEN];

/// Where `spiderfootplus serve` keeps its API token, so it survives restarts.
pub const SERVE_TOKEN: &str = "serve_token";

/// True for a name in [`RESERVED`].
pub fn is_reserved(name: &str) -> bool {
    RESERVED.iter().any(|r| r.eq_ignore_ascii_case(name))
}

/// Spiderfootplus's configuration folder (key store, saved profiles, the
/// per-user config file): `SPIDERFOOTPLUS_CONFIG_DIR`, else the per-user one.
/// The Docker image sets the variable, so the folder is in its data volume.
pub fn default_dir() -> Result<PathBuf> {
    if let Some(d) = std::env::var_os("SPIDERFOOTPLUS_CONFIG_DIR").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(d));
    }
    directories::ProjectDirs::from("", "", "spiderfootplus")
        .map(|pd| pd.config_dir().to_path_buf())
        .context("could not resolve a configuration directory; set SPIDERFOOTPLUS_CONFIG_DIR")
}

impl Keystore {
    /// Open the store in the user's config directory, creating nothing until a
    /// key is set.
    pub fn open() -> Result<Self> {
        Self::open_at(&default_dir()?)
    }

    /// Open a store rooted at a specific directory (used by tests).
    pub fn open_at(dir: &Path) -> Result<Self> {
        let path = dir.join("keys.enc");
        let keyfile = dir.join("master.key");
        let data = if path.exists() {
            decrypt_file(&path, &keyfile)?
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            path,
            keyfile,
            data,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Module names that have a key, sorted. The store's own entries (the
    /// Cloud token, the server token) are not module keys and are left out.
    pub fn names(&self) -> Vec<String> {
        self.data
            .keys()
            .filter(|k| !is_reserved(k))
            .cloned()
            .collect()
    }

    pub fn contains(&self, module: &str) -> bool {
        self.data.contains_key(&module.to_lowercase())
    }

    pub fn get(&self, module: &str) -> Option<&str> {
        self.data.get(&module.to_lowercase()).map(|s| s.as_str())
    }

    /// Store a key for a module and persist.
    pub fn set(&mut self, module: &str, key: &str) -> Result<()> {
        self.data.insert(module.to_lowercase(), key.to_string());
        self.save()
    }

    /// Remove a module's key and persist. Returns whether one existed.
    pub fn remove(&mut self, module: &str) -> Result<bool> {
        let had = self.data.remove(&module.to_lowercase()).is_some();
        self.save()?;
        Ok(had)
    }

    /// Fill in any API keys the config does not already have. Keys set
    /// explicitly in the config file or environment take precedence.
    pub fn merge_into(&self, cfg: &mut GlobalConfig) {
        for (module, key) in self.data.iter().filter(|(k, _)| !is_reserved(k)) {
            cfg.api_keys
                .entry(module.clone())
                .or_insert_with(|| key.clone());
        }
    }

    fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let plaintext = serde_json::to_vec(&self.data)?;
        let passphrase = std::env::var("SPIDERFOOTPLUS_KEYS_PASSPHRASE")
            .ok()
            .filter(|s| !s.is_empty());
        let mut salt = [0u8; 16];
        let (mode, key) = match passphrase {
            Some(p) => {
                rand::rngs::OsRng.fill_bytes(&mut salt);
                (MODE_PASSPHRASE, derive_from_passphrase(&p, &salt)?)
            }
            None => (MODE_MACHINE, read_or_create_machine_key(&self.keyfile)?),
        };
        let cipher = XChaCha20Poly1305::new_from_slice(&key).expect("32-byte key");
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), plaintext.as_ref())
            .map_err(|e| anyhow!("encrypting key store: {e}"))?;
        let mut out = Vec::with_capacity(HEADER + ct.len());
        out.extend_from_slice(MAGIC);
        out.push(mode);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        write_private(&self.path, &out)
    }
}

fn derive_from_passphrase(passphrase: &str, salt: &[u8; 16]) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    argon2::Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|e| anyhow!("deriving key from passphrase: {e}"))?;
    Ok(out)
}

fn read_or_create_machine_key(keyfile: &Path) -> Result<[u8; 32]> {
    if keyfile.exists() {
        let bytes = std::fs::read(keyfile)?;
        ensure!(
            bytes.len() == 32,
            "master key file is corrupt; expected 32 bytes"
        );
        let mut k = [0u8; 32];
        k.copy_from_slice(&bytes);
        Ok(k)
    } else {
        let mut k = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut k);
        if let Some(parent) = keyfile.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_private(keyfile, &k)?;
        Ok(k)
    }
}

fn decrypt_file(path: &Path, keyfile: &Path) -> Result<BTreeMap<String, String>> {
    let bytes = std::fs::read(path)?;
    ensure!(
        bytes.len() > HEADER && &bytes[0..4] == MAGIC,
        "not a Spiderfootplus key store: {}",
        path.display()
    );
    let mode = bytes[4];
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bytes[5..21]);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&bytes[21..45]);
    let ct = &bytes[HEADER..];
    let key = match mode {
        MODE_PASSPHRASE => {
            let p = std::env::var("SPIDERFOOTPLUS_KEYS_PASSPHRASE")
                .ok()
                .filter(|s| !s.is_empty())
                .context(
                    "this key store is passphrase-protected; set SPIDERFOOTPLUS_KEYS_PASSPHRASE",
                )?;
            derive_from_passphrase(&p, &salt)?
        }
        _ => read_or_create_machine_key(keyfile)?,
    };
    let cipher = XChaCha20Poly1305::new_from_slice(&key).expect("32-byte key");
    let pt = cipher
        .decrypt(XNonce::from_slice(&nonce), ct)
        .map_err(|_| {
            anyhow!("could not decrypt the key store (wrong passphrase or master key?)")
        })?;
    Ok(serde_json::from_slice(&pt)?)
}

/// Write a file and restrict it to the owner (0600 on Unix).
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key a passphrase gives must never change: a key store written by
    /// an earlier version is opened with it. A dependency update that moved
    /// Argon2's defaults would fail here instead of locking users out.
    #[test]
    fn a_passphrase_always_gives_the_same_key() {
        let key = derive_from_passphrase("correct horse battery staple", &[7u8; 16]).unwrap();
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "799f12b9e17710824482d829835acb69f5a9355bf774c4f07342823b11b90928"
        );
    }

    #[test]
    fn machine_key_round_trip() {
        let dir = std::env::temp_dir().join(format!("bskeys-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        {
            let mut ks = Keystore::open_at(&dir).unwrap();
            ks.set("Shodan", "secret-123").unwrap();
            ks.set("hunter", "abc").unwrap();
            assert!(ks.contains("shodan")); // case-insensitive
        }
        // Reopen: keys survive, values decrypt.
        let ks = Keystore::open_at(&dir).unwrap();
        assert_eq!(ks.get("shodan"), Some("secret-123"));
        assert_eq!(ks.names(), vec!["hunter".to_string(), "shodan".to_string()]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn wrong_master_key_fails_to_decrypt() {
        let a = std::env::temp_dir().join(format!("bska-{}", uuid::Uuid::new_v4()));
        let b = std::env::temp_dir().join(format!("bskb-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        {
            let mut ks = Keystore::open_at(&a).unwrap();
            ks.set("shodan", "topsecret").unwrap();
        }
        // Move the ciphertext next to a different (freshly generated) master key.
        let mut other = Keystore::open_at(&b).unwrap();
        other.set("placeholder", "x").unwrap(); // generates b/master.key
        std::fs::copy(a.join("keys.enc"), b.join("keys.enc")).unwrap();
        assert!(Keystore::open_at(&b).is_err(), "decryption should fail");
        std::fs::remove_dir_all(&a).ok();
        std::fs::remove_dir_all(&b).ok();
    }

    #[test]
    fn merge_into_does_not_override_existing() {
        let dir = std::env::temp_dir().join(format!("bskm-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut ks = Keystore::open_at(&dir).unwrap();
        ks.set("shodan", "from-store").unwrap();
        ks.set("hunter", "store-hunter").unwrap();
        let mut cfg = GlobalConfig::default();
        cfg.api_keys.insert("shodan".into(), "from-config".into());
        ks.merge_into(&mut cfg);
        assert_eq!(cfg.api_keys.get("shodan").unwrap(), "from-config"); // config wins
        assert_eq!(cfg.api_keys.get("hunter").unwrap(), "store-hunter"); // store fills gap
        std::fs::remove_dir_all(&dir).ok();
    }
}
