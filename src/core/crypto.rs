use aes_gcm::{
    aead::{Aead as AesAead, KeyInit as AesKeyInit},
    Aes256Gcm, Key as AesKey, Nonce as AesNonce,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use chacha20poly1305::{ChaCha20Poly1305, Key as ChaKey, Nonce as ChaNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use md5::Md5;
use pbkdf2::pbkdf2_hmac;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::fs::File;
use std::io::Read;
use std::path::Path;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug, Default)]
pub struct DigestSet {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub sha512: String,
}

pub fn compute_hashes(data: &[u8]) -> DigestSet {
    let mut h_md5 = <Md5 as md5::Digest>::new();
    md5::Digest::update(&mut h_md5, data);

    let mut h_sha1 = <Sha1 as sha1::Digest>::new();
    sha1::Digest::update(&mut h_sha1, data);

    let mut h_256 = Sha256::new();
    h_256.update(data);

    let mut h_512 = Sha512::new();
    h_512.update(data);

    DigestSet {
        md5: hex::encode(md5::Digest::finalize(h_md5)),
        sha1: hex::encode(sha1::Digest::finalize(h_sha1)),
        sha256: hex::encode(h_256.finalize()),
        sha512: hex::encode(h_512.finalize()),
    }
}

pub fn compute_file_hashes(path: &Path) -> Result<(u64, DigestSet), String> {
    let mut file = File::open(path).map_err(|e| format!("Không mở được file: {}", e))?;
    let mut h_md5 = <Md5 as md5::Digest>::new();
    let mut h_sha1 = <Sha1 as sha1::Digest>::new();
    let mut h_256 = Sha256::new();
    let mut h_512 = Sha512::new();
    let mut buf = [0u8; 65536];
    let mut total: u64 = 0;

    loop {
        let n = file.read(&mut buf).map_err(|e| format!("Lỗi đọc file: {}", e))?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        total += n as u64;
        md5::Digest::update(&mut h_md5, chunk);
        sha1::Digest::update(&mut h_sha1, chunk);
        h_256.update(chunk);
        h_512.update(chunk);
    }

    Ok((
        total,
        DigestSet {
            md5: hex::encode(md5::Digest::finalize(h_md5)),
            sha1: hex::encode(sha1::Digest::finalize(h_sha1)),
            sha256: hex::encode(h_256.finalize()),
            sha512: hex::encode(h_512.finalize()),
        },
    ))
}

pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

pub fn verify_jwt_hs256(token: &str, secret: &str) -> Result<bool, String> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 {
        return Err("JWT phải gồm 3 phần".into());
    }
    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| format!("Lỗi Base64URL header: {}", e))?;
    let hdr: serde_json::Value = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| format!("Lỗi JSON header: {}", e))?;
    let alg = hdr.get("alg").and_then(|v| v.as_str()).unwrap_or("");
    if alg != "HS256" {
        return Err(format!("Chỉ hỗ trợ xác minh HS256 (token dùng '{}')", alg));
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .map_err(|_| "Secret key không hợp lệ".to_string())?;
    mac.update(signing_input.as_bytes());
    let expected = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());

    let a = parts[2].as_bytes();
    let b = expected.as_bytes();
    let mut diff = a.len() ^ b.len();
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= (x ^ y) as usize;
    }
    Ok(diff == 0)
}

#[derive(Serialize, Deserialize)]
struct CipherBundle {
    v: u8,
    alg: String,
    kdf: String,
    salt: String,
    nonce: String,
    ct: String,
}

fn derive_key_256(passphrase: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), salt, 100_000, &mut key);
    key
}

pub fn aes_gcm_encrypt(plaintext: &str, passphrase: &str) -> Result<String, String> {
    if passphrase.is_empty() {
        return Err("Vui lòng nhập Passphrase".into());
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let key = derive_key_256(passphrase, &salt);
    let cipher = Aes256Gcm::new(AesKey::<Aes256Gcm>::from_slice(&key));
    let ct = cipher
        .encrypt(AesNonce::from_slice(&nonce), plaintext.as_bytes())
        .map_err(|_| "Lỗi mã hóa AES-256-GCM".to_string())?;

    serde_json::to_string_pretty(&CipherBundle {
        v: 1,
        alg: "AES-256-GCM".into(),
        kdf: "PBKDF2-HMAC-SHA256-100000".into(),
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(nonce),
        ct: STANDARD.encode(ct),
    })
    .map_err(|e| e.to_string())
}

pub fn aes_gcm_decrypt(bundle_json: &str, passphrase: &str) -> Result<String, String> {
    if passphrase.is_empty() {
        return Err("Vui lòng nhập Passphrase".into());
    }
    let b: CipherBundle =
        serde_json::from_str(bundle_json.trim()).map_err(|_| "JSON CipherBundle không hợp lệ".to_string())?;
    if b.alg != "AES-256-GCM" {
        return Err(format!("Bundle dùng '{}', không phải AES-256-GCM", b.alg));
    }
    let salt = STANDARD.decode(&b.salt).map_err(|_| "Salt Base64 lỗi".to_string())?;
    let nonce = STANDARD.decode(&b.nonce).map_err(|_| "Nonce Base64 lỗi".to_string())?;
    let ct = STANDARD.decode(&b.ct).map_err(|_| "Ciphertext Base64 lỗi".to_string())?;
    if nonce.len() != 12 {
        return Err("Nonce phải dài 12 byte".into());
    }

    let key = derive_key_256(passphrase, &salt);
    let cipher = Aes256Gcm::new(AesKey::<Aes256Gcm>::from_slice(&key));
    let pt = cipher
        .decrypt(AesNonce::from_slice(&nonce), ct.as_slice())
        .map_err(|_| "Giải mã thất bại — sai Passphrase hoặc Tag không hợp lệ".to_string())?;
    String::from_utf8(pt).map_err(|_| "Dữ liệu giải mã không phải UTF-8".to_string())
}

pub fn chacha20_encrypt(plaintext: &str, passphrase: &str) -> Result<String, String> {
    if passphrase.is_empty() {
        return Err("Vui lòng nhập Passphrase".into());
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let key = derive_key_256(passphrase, &salt);
    let cipher = ChaCha20Poly1305::new(ChaKey::from_slice(&key));
    let ct = cipher
        .encrypt(ChaNonce::from_slice(&nonce), plaintext.as_bytes())
        .map_err(|_| "Lỗi mã hóa ChaCha20-Poly1305".to_string())?;

    serde_json::to_string_pretty(&CipherBundle {
        v: 1,
        alg: "CHACHA20-POLY1305".into(),
        kdf: "PBKDF2-HMAC-SHA256-100000".into(),
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(nonce),
        ct: STANDARD.encode(ct),
    })
    .map_err(|e| e.to_string())
}

pub fn chacha20_decrypt(bundle_json: &str, passphrase: &str) -> Result<String, String> {
    if passphrase.is_empty() {
        return Err("Vui lòng nhập Passphrase".into());
    }
    let b: CipherBundle =
        serde_json::from_str(bundle_json.trim()).map_err(|_| "JSON CipherBundle không hợp lệ".to_string())?;
    if b.alg != "CHACHA20-POLY1305" {
        return Err(format!("Bundle dùng '{}', không phải CHACHA20-POLY1305", b.alg));
    }
    let salt = STANDARD.decode(&b.salt).map_err(|_| "Salt Base64 lỗi".to_string())?;
    let nonce = STANDARD.decode(&b.nonce).map_err(|_| "Nonce Base64 lỗi".to_string())?;
    let ct = STANDARD.decode(&b.ct).map_err(|_| "Ciphertext Base64 lỗi".to_string())?;
    if nonce.len() != 12 {
        return Err("Nonce phải dài 12 byte".into());
    }

    let key = derive_key_256(passphrase, &salt);
    let cipher = ChaCha20Poly1305::new(ChaKey::from_slice(&key));
    let pt = cipher
        .decrypt(ChaNonce::from_slice(&nonce), ct.as_slice())
        .map_err(|_| "Giải mã thất bại — sai Passphrase hoặc Tag không hợp lệ".to_string())?;
    String::from_utf8(pt).map_err(|_| "Dữ liệu giải mã không phải UTF-8".to_string())
}

pub fn ed25519_generate() -> (String, String) {
    let mut sk = [0u8; 32];
    OsRng.fill_bytes(&mut sk);
    let signing = SigningKey::from_bytes(&sk);
    let verifying = signing.verifying_key();
    (hex::encode(signing.to_bytes()), hex::encode(verifying.to_bytes()))
}

pub fn ed25519_sign(priv_hex: &str, msg: &[u8]) -> Result<String, String> {
    let raw = hex::decode(priv_hex.trim()).map_err(|_| "Private key Hex không hợp lệ".to_string())?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| "Private key Ed25519 phải dài đúng 32 bytes (64 ký tự hex)".to_string())?;
    let signing = SigningKey::from_bytes(&arr);
    let sig = signing.sign(msg);
    Ok(hex::encode(sig.to_bytes()))
}

pub fn ed25519_verify(pub_hex: &str, msg: &[u8], sig_hex: &str) -> Result<bool, String> {
    let pub_raw = hex::decode(pub_hex.trim()).map_err(|_| "Public key Hex không hợp lệ".to_string())?;
    let pub_arr: [u8; 32] = pub_raw
        .try_into()
        .map_err(|_| "Public key Ed25519 phải dài 32 bytes (64 hex)".to_string())?;
    let vk = VerifyingKey::from_bytes(&pub_arr).map_err(|_| "Public key Ed25519 không hợp lệ".to_string())?;

    let sig_raw = hex::decode(sig_hex.trim()).map_err(|_| "Signature Hex không hợp lệ".to_string())?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| "Signature Ed25519 phải dài 64 bytes (128 hex)".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);

    Ok(vk.verify(msg, &sig).is_ok())
}

pub fn b64_encode(text: &str) -> String {
    STANDARD.encode(text.as_bytes())
}

pub fn b64_decode(text: &str) -> Result<String, String> {
    let bytes = STANDARD
        .decode(text.trim())
        .map_err(|e| format!("Base64 decode error: {}", e))?;
    String::from_utf8(bytes).map_err(|_| "Dữ liệu không phải UTF-8".into())
}

pub fn b64url_encode(text: &str) -> String {
    URL_SAFE_NO_PAD.encode(text.as_bytes())
}

pub fn b64url_decode(text: &str) -> Result<String, String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(text.trim())
        .map_err(|e| format!("Base64URL decode error: {}", e))?;
    String::from_utf8(bytes).map_err(|_| "Dữ liệu không phải UTF-8".into())
}

pub fn hex_encode(text: &str) -> String {
    hex::encode(text.as_bytes())
}

pub fn hex_decode(text: &str) -> Result<String, String> {
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = hex::decode(&clean).map_err(|e| format!("Hex decode error: {}", e))?;
    String::from_utf8(bytes).map_err(|_| "Dữ liệu hex không phải UTF-8 hợp lệ".into())
}

pub fn url_encode(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

pub fn url_decode(text: &str) -> String {
    url::form_urlencoded::parse(text.as_bytes())
        .map(|(k, v)| if v.is_empty() { k.into_owned() } else { format!("{}={}", k, v) })
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kat_hashes_and_aead_roundtrip() {
        let d = compute_hashes(b"abc");
        assert_eq!(
            d.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let ct_aes = aes_gcm_encrypt("lvxos secret", "Pass#123").unwrap();
        assert_eq!(aes_gcm_decrypt(&ct_aes, "Pass#123").unwrap(), "lvxos secret");
        assert!(aes_gcm_decrypt(&ct_aes, "WrongPass").is_err());

        let ct_cha = chacha20_encrypt("lvxos chacha", "Pass#123").unwrap();
        assert_eq!(chacha20_decrypt(&ct_cha, "Pass#123").unwrap(), "lvxos chacha");
        assert!(chacha20_decrypt(&ct_cha, "WrongPass").is_err());
    }

    #[test]
    fn ed25519_sign_and_verify_works() {
        let (sk, pk) = ed25519_generate();
        let sig = ed25519_sign(&sk, b"LVXOS-WHITEHAT").unwrap();
        assert!(ed25519_verify(&pk, b"LVXOS-WHITEHAT", &sig).unwrap());
        assert!(!ed25519_verify(&pk, b"TAMPERED", &sig).unwrap());
    }

    #[test]
    fn jwt_hs256_verify_works() {
        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let pay = URL_SAFE_NO_PAD.encode(br#"{"sub":"op"}"#);
        let input = format!("{}.{}", hdr, pay);
        let mut mac = <HmacSha256 as Mac>::new_from_slice(b"my-secret-256").unwrap();
        mac.update(input.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        let jwt = format!("{}.{}", input, sig);
        assert!(verify_jwt_hs256(&jwt, "my-secret-256").unwrap());
        assert!(!verify_jwt_hs256(&jwt, "wrong-secret").unwrap());
    }
}
