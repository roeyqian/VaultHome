//! Encrypted custom DAT storage. Every named password is required.
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use chrono::Utc;
use rand::{RngCore, rngs::OsRng};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const MAX_PASSWORDS: usize = 8;
const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
mod storage;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    /// 校验失败；携带翻译键（`error.*`），由界面层翻译。
    #[error("{0}")]
    Invalid(&'static str),
    #[error("密码组合不正确，或档案已损坏。请检查每一个密码。")]
    Authentication,
    #[error("此档案已被另一个窗口修改。请锁定后重新解锁，避免覆盖其他修改。")]
    Conflict,
    #[error("档案不存在。")]
    NotFound,
    #[error("档案文件版本不受支持。")]
    Version,
    #[error("文件操作失败：{0}")]
    Io(#[from] std::io::Error),
    #[error("档案数据格式损坏。")]
    Format,
}
pub type Result<T> = std::result::Result<T, VaultError>;

#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct PasswordInput {
    pub alias: String,
    pub password: String,
    pub confirm: String,
}

impl PasswordInput {
    pub fn empty(alias: impl Into<String>) -> Self {
        let mut input = Self::default();
        input.alias = alias.into();
        input
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasswordSlot {
    pub id: String,
    pub alias: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub slots: Vec<PasswordSlot>,
    pub salt: [u8; 16],
    pub created_at: i64,
}

#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Account {
    pub id: String,
    pub platform: String,
    pub title: String,
    pub username: String,
    pub email: String,
    #[serde(default)]
    pub phone: String,
    pub password: String,
    pub website: String,
    /// Stored recovery codes or a TOTP secret, not a live OTP generator.
    pub two_factor: String,
    pub notes: String,
    /// Legacy trash flag from older vaults; such accounts are purged on load.
    #[serde(default, rename = "deleted", skip_serializing)]
    pub(crate) legacy_deleted: bool,
    pub updated_at: i64,
}

impl Account {
    pub fn new(platform: &str) -> Self {
        let mut account = Self::default();
        account.id = Uuid::new_v4().to_string();
        account.platform = platform.to_owned();
        account.updated_at = Utc::now().timestamp();
        account
    }

    pub fn validate(&self) -> Result<()> {
        if self.title.trim().is_empty() || self.platform.trim().is_empty() {
            return Err(VaultError::Invalid("error.account_required"));
        }
        if self.title.len() > 300 || self.platform.len() > 150 {
            return Err(VaultError::Invalid("error.account_length"));
        }
        if [
            &self.username,
            &self.email,
            &self.phone,
            &self.password,
            &self.website,
            &self.two_factor,
            &self.notes,
        ]
        .iter()
        .any(|v| v.len() > 65_536)
        {
            return Err(VaultError::Invalid("error.field_length"));
        }
        Ok(())
    }
}

#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultData {
    pub accounts: Vec<Account>,
}

pub struct Session {
    pub profile: Profile,
    pub data: VaultData,
    master_key: Zeroizing<[u8; 32]>,
    revision: i64,
}

#[derive(Clone)]
pub struct Store {
    pub path: PathBuf,
}

struct Stored {
    profile: Profile,
    wrapped_key: Vec<u8>,
    payload: Vec<u8>,
    revision: i64,
}

fn invalid(key: &'static str) -> VaultError {
    VaultError::Invalid(key)
}

fn validate_passwords(inputs: &[PasswordInput]) -> Result<()> {
    if inputs.is_empty() || inputs.len() > MAX_PASSWORDS {
        return Err(invalid("error.password_count"));
    }
    let mut aliases = HashSet::new();
    for input in inputs {
        let alias = input.alias.trim();
        if alias.is_empty() || alias.len() > 100 || !aliases.insert(alias.to_lowercase()) {
            return Err(invalid("error.alias"));
        }
        if input.password.chars().count() < 8 || input.password.len() > 1024 {
            return Err(invalid("error.password_length"));
        }
        if input.password != input.confirm {
            return Err(invalid("error.confirm"));
        }
    }
    Ok(())
}

fn make_slots(inputs: &[PasswordInput]) -> Vec<PasswordSlot> {
    inputs
        .iter()
        .map(|input| PasswordSlot {
            id: Uuid::new_v4().to_string(),
            alias: input.alias.trim().into(),
        })
        .collect()
}

/// Encode ALL passwords unambiguously first, then invoke Argon2id exactly once.
/// Each component is prefixed with its UTF-8 byte length (u32 little endian).
fn combined_key(
    profile_id: &str,
    salt: &[u8; 16],
    slots: &[PasswordSlot],
    passwords: &[PasswordInput],
) -> Result<Zeroizing<[u8; 32]>> {
    if slots.is_empty() || slots.len() > MAX_PASSWORDS || slots.len() != passwords.len() {
        return Err(VaultError::Authentication);
    }
    let params = Params::new(2_097_152, 8, 1, Some(32)).map_err(|_| VaultError::Format)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    // Bounds above and in decode_slots keep this below 16 KiB. Reserving once
    // avoids leaving password-bearing buffers behind through Vec reallocation.
    let mut encoded = Zeroizing::new(Vec::with_capacity(16_384));
    encoded.extend_from_slice(b"VaultHome/v1/all-passwords-required\0");
    encode_part(&mut encoded, profile_id.as_bytes());
    encoded.extend_from_slice(&(slots.len() as u32).to_le_bytes());
    for (slot, input) in slots.iter().zip(passwords) {
        if slot.alias != input.alias.trim() || input.password.len() > 1024 {
            return Err(VaultError::Authentication);
        }
        encode_part(&mut encoded, slot.id.as_bytes());
        encode_part(&mut encoded, slot.alias.as_bytes());
        encode_part(&mut encoded, input.password.as_bytes());
    }
    let mut output = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(&encoded, salt, &mut *output)
        .map_err(|_| VaultError::Authentication)?;
    Ok(output)
}

fn encode_part(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_le_bytes());
    output.extend_from_slice(value);
}

fn seal(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let encrypted = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Format)?;
    let mut output = nonce.to_vec();
    output.extend(encrypted);
    Ok(output)
}

fn open(key: &[u8; 32], encrypted: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if encrypted.len() < 40 || encrypted.len() > MAX_PAYLOAD + 40 {
        return Err(VaultError::Authentication);
    }
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(&encrypted[..24]),
            Payload {
                msg: &encrypted[24..],
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| VaultError::Authentication)
}

fn aad(profile_id: &str, purpose: &str) -> Vec<u8> {
    format!("VaultHome/v1/{purpose}/{profile_id}").into_bytes()
}
