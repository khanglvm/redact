use crate::error::RedactError;
use crate::types::TokenStore;
use crate::validators::norm_key;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use sha2::Sha256;
use std::fs;
use std::path::{Path, PathBuf};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize)]
pub struct SessionInfo {
    pub session: String,
    pub count: usize,
    pub updated_at: i64,
}

/// Encrypted SQLite WAL vault for reversible tokenization.
///
/// Plaintext values are encrypted with AES-256-GCM before storage; deterministic lookups use
/// keyed HMAC-SHA256 so raw values never sit in SQLite indexes.
pub struct Vault {
    conn: Connection,
    key: [u8; 32],
}

impl Vault {
    /// Opens the default user vault (`$REDACT_VAULT_PATH` or `~/.config/redact/vault.db`).
    pub fn open_default() -> Result<Self, RedactError> {
        let db_path = if let Ok(p) = std::env::var("REDACT_VAULT_PATH") {
            PathBuf::from(p)
        } else {
            let base = dirs::config_dir()
                .ok_or_else(|| RedactError::Vault("cannot resolve user config directory".into()))?;
            base.join("redact").join("vault.db")
        };
        Self::open(&db_path)
    }

    /// Opens or initializes an encrypted vault at `db_path`.
    pub fn open(db_path: &Path) -> Result<Self, RedactError> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let key_path = db_path.with_extension("key");
        let key = load_or_create_key(&key_path)?;
        let conn = Connection::open(db_path).map_err(|e| RedactError::Vault(e.to_string()))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| RedactError::Vault(e.to_string()))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS tokens (
                session TEXT NOT NULL,
                category TEXT NOT NULL,
                num INTEGER NOT NULL,
                lookup_hash BLOB NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (session, category, num),
                UNIQUE (session, category, lookup_hash)
            );
            CREATE INDEX IF NOT EXISTS idx_tokens_lookup
                ON tokens (session, category, lookup_hash);",
        )
        .map_err(|e| RedactError::Vault(e.to_string()))?;
        Ok(Self { conn, key })
    }

    pub fn list_sessions(&self) -> Result<Vec<SessionInfo>, RedactError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT session, COUNT(*), MAX(updated_at)
                 FROM tokens
                 GROUP BY session
                 ORDER BY MAX(updated_at) DESC",
            )
            .map_err(|e| RedactError::Vault(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(SessionInfo {
                    session: row.get(0)?,
                    count: row.get::<_, i64>(1)? as usize,
                    updated_at: row.get(2)?,
                })
            })
            .map_err(|e| RedactError::Vault(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| RedactError::Vault(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn delete_session(&self, session: &str) -> Result<usize, RedactError> {
        self.conn
            .execute("DELETE FROM tokens WHERE session = ?1", params![session])
            .map_err(|e| RedactError::Vault(e.to_string()))
    }

    pub fn purge(&self) -> Result<usize, RedactError> {
        self.conn
            .execute("DELETE FROM tokens", [])
            .map_err(|e| RedactError::Vault(e.to_string()))
    }

    fn lookup_hash(&self, session: &str, category: &str, value: &str) -> Vec<u8> {
        let norm = norm_key(category, value);
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.key).expect("HMAC key size");
        mac.update(session.as_bytes());
        mac.update(&[0]);
        mac.update(category.as_bytes());
        mac.update(&[0]);
        mac.update(norm.as_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    fn encrypt(&self, plaintext: &str) -> Result<([u8; 12], Vec<u8>), RedactError> {
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| RedactError::Vault(e.to_string()))?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|e| RedactError::Vault(e.to_string()))?;
        Ok((nonce_bytes, ct))
    }

    fn decrypt(&self, nonce_bytes: &[u8], ciphertext: &[u8]) -> Result<String, RedactError> {
        if nonce_bytes.len() != 12 {
            return Err(RedactError::Vault("corrupt nonce length".into()));
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| RedactError::Vault(e.to_string()))?;
        let pt = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|e| RedactError::Vault(e.to_string()))?;
        String::from_utf8(pt).map_err(|e| RedactError::Vault(e.to_string()))
    }
}

impl TokenStore for Vault {
    fn get_or_create(
        &mut self,
        session: &str,
        category: &str,
        value: &str,
    ) -> Result<String, RedactError> {
        let cat = category.to_ascii_uppercase();
        let hash = self.lookup_hash(session, &cat, value);

        let existing: Option<i64> = self
            .conn
            .query_row(
                "SELECT num FROM tokens WHERE session = ?1 AND category = ?2 AND lookup_hash = ?3",
                params![session, &cat, &hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| RedactError::Vault(e.to_string()))?;

        if let Some(num) = existing {
            return Ok(format!("[{cat}_{num}]"));
        }

        let max_num: Option<i64> = self
            .conn
            .query_row(
                "SELECT MAX(num) FROM tokens WHERE session = ?1 AND category = ?2",
                params![session, &cat],
                |row| row.get(0),
            )
            .map_err(|e| RedactError::Vault(e.to_string()))?;
        let next_num = max_num.unwrap_or(0) + 1;
        let (nonce, ct) = self.encrypt(value)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        self.conn
            .execute(
                "INSERT INTO tokens (session, category, num, lookup_hash, nonce, ciphertext, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![session, &cat, next_num, &hash, &nonce[..], &ct, now],
            )
            .map_err(|e| RedactError::Vault(e.to_string()))?;

        Ok(format!("[{cat}_{next_num}]"))
    }

    fn resolve(
        &self,
        session: &str,
        category: &str,
        number: u64,
    ) -> Result<Option<String>, RedactError> {
        let cat = category.to_ascii_uppercase();
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT nonce, ciphertext FROM tokens WHERE session = ?1 AND category = ?2 AND num = ?3",
                params![session, &cat, number as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| RedactError::Vault(e.to_string()))?;

        match row {
            None => Ok(None),
            Some((nonce, ct)) => Ok(Some(self.decrypt(&nonce, &ct)?)),
        }
    }
}

fn load_or_create_key(key_path: &Path) -> Result<[u8; 32], RedactError> {
    if let Ok(env_key) = std::env::var("REDACT_VAULT_KEY") {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(env_key.trim())
            .map_err(|e| RedactError::Vault(format!("invalid REDACT_VAULT_KEY base64: {e}")))?;
        return raw
            .try_into()
            .map_err(|_| RedactError::Vault("REDACT_VAULT_KEY must decode to 32 bytes".into()));
    }

    if key_path.exists() {
        let content = fs::read_to_string(key_path)?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(content.trim())
            .map_err(|e| RedactError::Vault(format!("corrupt vault key file: {e}")))?;
        return raw
            .try_into()
            .map_err(|_| RedactError::Vault("vault key file must contain 32 bytes".into()));
    }

    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    let encoded = base64::engine::general_purpose::STANDARD.encode(key);
    fs::write(key_path, encoded)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}
