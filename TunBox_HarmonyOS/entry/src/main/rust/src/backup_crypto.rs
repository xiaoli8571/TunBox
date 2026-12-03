//! AES-256-GCM + PBKDF2-SHA256 backup encryption engine (Phase 2).
//!
//! 1:1 compatible with `BackupCrypto.ets` v1 envelope contract:
//! ```json
//! {
//!   "app": "TunBox-Encrypted",
//!   "version": "1",
//!   "kdf": { "name": "PBKDF2-SHA256", "iterations": 100000, "salt": "<base64>" },
//!   "cipher": { "name": "AES-256-GCM", "iv": "<base64>" },
//!   "ciphertext": "<base64>"
//! }
//! ```
//! `ciphertext` stores `[encrypted_bytes || 16-byte GCM auth tag]`.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use hmac::Hmac;
use pbkdf2::pbkdf2;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

pub const ENCRYPTED_APP: &str = "TunBox-Encrypted";
const KDF_ITERATIONS: u32 = 100_000;
const KEY_BYTES_LEN: usize = 32;
const IV_BYTES_LEN: usize = 12;
const SALT_BYTES_LEN: usize = 16;
const TAG_BYTES_LEN: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupCryptoOutcome {
    pub ok: bool,
    pub text: String,
    pub message: String,
    pub err: String,
}

impl BackupCryptoOutcome {
    fn ok(text: String) -> Self {
        Self {
            ok: true,
            text,
            message: String::new(),
            err: String::new(),
        }
    }

    fn fail(message: &str, err: impl Into<String>) -> Self {
        Self {
            ok: false,
            text: String::new(),
            message: message.to_string(),
            err: err.into(),
        }
    }
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn derive_key(password: &str, salt: &[u8], iterations: u32) -> Result<[u8; KEY_BYTES_LEN], String> {
    let mut key = [0u8; KEY_BYTES_LEN];
    pbkdf2::<Hmac<Sha256>>(password.as_bytes(), salt, iterations, &mut key)
        .map_err(|e| format!("pbkdf2 error: {e}"))?;
    Ok(key)
}

/// Deterministic helper used internally and by unit tests; production `encrypt` uses OS CSPRNG.
pub fn encrypt_with_nonce(
    plain_json: &str,
    password: &str,
    salt: &[u8; SALT_BYTES_LEN],
    iv: &[u8; IV_BYTES_LEN],
) -> BackupCryptoOutcome {
    if utf16_len(password) < 4 {
        return BackupCryptoOutcome::fail("密码至少 4 个字符", "");
    }
    let key = match derive_key(password, salt, KDF_ITERATIONS) {
        Ok(k) => k,
        Err(e) => return BackupCryptoOutcome::fail("加密失败，请重试", e),
    };
    let cipher = Aes256Gcm::new_from_slice(&key);
    let cipher = match cipher {
        Ok(c) => c,
        Err(e) => return BackupCryptoOutcome::fail("加密失败，请重试", format!("{e}")),
    };
    let nonce = Nonce::from_slice(iv);
    // aes-gcm appends the 16-byte authentication tag to the ciphertext: [ct || tag]
    let cipher_bytes = match cipher.encrypt(nonce, plain_json.as_bytes()) {
        Ok(b) => b,
        Err(e) => return BackupCryptoOutcome::fail("加密失败，请重试", format!("{e}")),
    };

    let salt_b64 = B64_STD.encode(salt);
    let iv_b64 = B64_STD.encode(iv);
    let cipher_b64 = B64_STD.encode(&cipher_bytes);

    let salt_json = match serde_json::to_string(&salt_b64) {
        Ok(s) => s,
        Err(e) => return BackupCryptoOutcome::fail("加密失败，请重试", format!("{e}")),
    };
    let iv_json = match serde_json::to_string(&iv_b64) {
        Ok(s) => s,
        Err(e) => return BackupCryptoOutcome::fail("加密失败，请重试", format!("{e}")),
    };
    let cipher_json = match serde_json::to_string(&cipher_b64) {
        Ok(s) => s,
        Err(e) => return BackupCryptoOutcome::fail("加密失败，请重试", format!("{e}")),
    };

    let envelope = format!(
        "{{\n  \"app\": \"TunBox-Encrypted\",\n  \"version\": \"1\",\n  \"kdf\": {{\n    \"name\": \"PBKDF2-SHA256\",\n    \"iterations\": {KDF_ITERATIONS},\n    \"salt\": {salt_json}\n  }},\n  \"cipher\": {{\n    \"name\": \"AES-256-GCM\",\n    \"iv\": {iv_json}\n  }},\n  \"ciphertext\": {cipher_json}\n}}"
    );
    BackupCryptoOutcome::ok(envelope)
}

/// Encrypt plaintext backup JSON into the v1 encrypted envelope JSON.
pub fn encrypt(plain_json: &str, password: &str) -> BackupCryptoOutcome {
    if utf16_len(password) < 4 {
        return BackupCryptoOutcome::fail("密码至少 4 个字符", "");
    }
    let mut salt = [0u8; SALT_BYTES_LEN];
    let mut iv = [0u8; IV_BYTES_LEN];
    if let Err(e) = getrandom::getrandom(&mut salt) {
        return BackupCryptoOutcome::fail("加密失败，请重试", format!("random salt failed: {e}"));
    }
    if let Err(e) = getrandom::getrandom(&mut iv) {
        return BackupCryptoOutcome::fail("加密失败，请重试", format!("random iv failed: {e}"));
    }
    encrypt_with_nonce(plain_json, password, &salt, &iv)
}

/// Check whether a backup text is a TunBox-Encrypted envelope.
pub fn is_encrypted(text: &str) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    val.get("app")
        .and_then(|v| v.as_str())
        .is_some_and(|app| app == ENCRYPTED_APP)
}

/// Decrypt a v1 encrypted envelope JSON back to plaintext JSON.
pub fn decrypt(envelope_json: &str, password: &str) -> BackupCryptoOutcome {
    let parsed: serde_json::Value = match serde_json::from_str(envelope_json) {
        Ok(v) => v,
        Err(e) => {
            return BackupCryptoOutcome::fail("解密失败：密码错误或文件已损坏", format!("{e}"))
        }
    };
    let app = parsed.get("app").and_then(|v| v.as_str());
    let ciphertext_b64 = parsed.get("ciphertext").and_then(|v| v.as_str());
    match (app, ciphertext_b64) {
        (Some(a), Some(c)) if a == ENCRYPTED_APP && !c.is_empty() => {}
        _ => return BackupCryptoOutcome::fail("不是合法的加密备份文件", ""),
    }
    let ciphertext_b64 = ciphertext_b64.unwrap_or("");

    let kdf_obj = parsed.get("kdf").and_then(|v| v.as_object());
    let cipher_obj = parsed.get("cipher").and_then(|v| v.as_object());

    let iterations = kdf_obj
        .and_then(|o| o.get("iterations"))
        .and_then(|v| v.as_f64())
        .filter(|n| n.is_finite() && *n >= 1000.0 && *n <= u32::MAX as f64)
        .map(|n| n as u32)
        .unwrap_or(KDF_ITERATIONS);

    let salt_b64 = kdf_obj.and_then(|o| o.get("salt")).and_then(|v| v.as_str());
    let iv_b64 = cipher_obj.and_then(|o| o.get("iv")).and_then(|v| v.as_str());
    let (Some(salt_b64), Some(iv_b64)) = (salt_b64, iv_b64) else {
        return BackupCryptoOutcome::fail("加密备份缺少密钥参数，文件已损坏", "");
    };

    let salt = match decode_base64_lenient(salt_b64) {
        Ok(b) => b,
        Err(e) => return BackupCryptoOutcome::fail("解密失败：密码错误或文件已损坏", e),
    };
    let iv = match decode_base64_lenient(iv_b64) {
        Ok(b) => b,
        Err(e) => return BackupCryptoOutcome::fail("解密失败：密码错误或文件已损坏", e),
    };
    let cipher_bytes = match decode_base64_lenient(ciphertext_b64) {
        Ok(b) => b,
        Err(e) => return BackupCryptoOutcome::fail("解密失败：密码错误或文件已损坏", e),
    };

    if salt.is_empty() || iv.is_empty() || cipher_bytes.len() < TAG_BYTES_LEN {
        return BackupCryptoOutcome::fail("加密备份缺少密钥参数，文件已损坏", "");
    }
    if iv.len() != IV_BYTES_LEN {
        return BackupCryptoOutcome::fail(
            "解密失败：密码错误或文件已损坏",
            format!("unsupported iv length: {}", iv.len()),
        );
    }

    let key = match derive_key(password, &salt, iterations) {
        Ok(k) => k,
        Err(e) => return BackupCryptoOutcome::fail("解密失败：密码错误或文件已损坏", e),
    };
    let cipher = match Aes256Gcm::new_from_slice(&key) {
        Ok(c) => c,
        Err(e) => {
            return BackupCryptoOutcome::fail("解密失败：密码错误或文件已损坏", format!("{e}"))
        }
    };
    let nonce = Nonce::from_slice(&iv);
    let plain_bytes = match cipher.decrypt(nonce, cipher_bytes.as_slice()) {
        Ok(p) => p,
        Err(e) => {
            return BackupCryptoOutcome::fail("解密失败：密码错误或文件已损坏", format!("{e}"))
        }
    };
    let plain_text = String::from_utf8_lossy(&plain_bytes).into_owned();
    BackupCryptoOutcome::ok(plain_text)
}

fn decode_base64_lenient(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    B64_STD
        .decode(cleaned.as_bytes())
        .map_err(|e| format!("base64 decode error: {e}"))
}

pub fn encrypt_json(plain_json: &str, password: &str) -> String {
    serde_json::to_string(&encrypt(plain_json, password)).unwrap_or_else(|_| {
        "{\"ok\":false,\"text\":\"\",\"message\":\"加密失败，请重试\",\"err\":\"serialize error\"}"
            .to_string()
    })
}

pub fn decrypt_json(envelope_json: &str, password: &str) -> String {
    serde_json::to_string(&decrypt(envelope_json, password)).unwrap_or_else(|_| {
        "{\"ok\":false,\"text\":\"\",\"message\":\"解密失败：密码错误或文件已损坏\",\"err\":\"serialize error\"}"
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_errors() {
        let short = encrypt("{\"a\":1}", "abc");
        assert!(!short.ok);
        assert_eq!(short.message, "密码至少 4 个字符");

        let plain = "{\"version\":1,\"nodes\":[{\"name\":\"🇭🇰 香港\"}]}";
        let enc = encrypt(plain, "pass1234");
        assert!(enc.ok, "encrypt failed: {:?}", enc);
        assert!(is_encrypted(&enc.text));
        assert!(!is_encrypted(plain));

        let dec = decrypt(&enc.text, "pass1234");
        assert!(dec.ok, "decrypt failed: {:?}", dec);
        assert_eq!(dec.text, plain);

        let wrong = decrypt(&enc.text, "wrongpass");
        assert!(!wrong.ok);
        assert_eq!(wrong.message, "解密失败：密码错误或文件已损坏");

        let bad_app = decrypt("{\"app\":\"Other\",\"ciphertext\":\"AAAA\"}", "pass1234");
        assert!(!bad_app.ok);
        assert_eq!(bad_app.message, "不是合法的加密备份文件");

        // Empty plaintext roundtrip (matches verify-backup-password-runtime.mjs)
        let enc_empty = encrypt("", "abcd");
        assert!(enc_empty.ok);
        let dec_empty = decrypt(&enc_empty.text, "abcd");
        assert!(dec_empty.ok);
        assert_eq!(dec_empty.text, "");
    }
}
