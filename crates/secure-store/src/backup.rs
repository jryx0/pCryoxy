use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::StoreError;

const MAGIC: &[u8; 8] = b"PCRYBK01";
const ITERATIONS: u32 = 200_000;
const MAX_ITERATIONS: u32 = 1_000_000;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 8 + 4 + SALT_LEN + NONCE_LEN + 8;
const TAG_LEN: usize = 16;
pub const MAX_BACKUP_SIZE: usize = 4 * 1024 * 1024;
const MAX_CONTENT: usize = MAX_BACKUP_SIZE - HEADER_LEN - TAG_LEN;
const MAX_PASSWORD: usize = 1024;

fn validate_password(password: &str) -> Result<(), StoreError> {
    if password.len() > MAX_PASSWORD || password.chars().count() < 8 {
        return Err(StoreError::TooLarge);
    }
    Ok(())
}

fn derive_key(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(password).expect("HMAC accepts keys of any length");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut digest = mac.finalize().into_bytes();
    let mut current = Zeroizing::new([0u8; 32]);
    current.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    let mut key = Zeroizing::new(*current);
    for _ in 1..iterations {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(password)
            .expect("HMAC accepts keys of any length");
        mac.update(current.as_ref());
        let mut digest = mac.finalize().into_bytes();
        current.copy_from_slice(&digest);
        digest.as_mut_slice().zeroize();
        for (byte, value) in key.iter_mut().zip(current.iter()) {
            *byte ^= value;
        }
    }
    key
}

/// Encrypts a bounded backup using an authenticated PCRYBK01 header.
pub fn seal(password: &str, plaintext: &[u8]) -> Result<Vec<u8>, StoreError> {
    validate_password(password)?;
    if plaintext.len() > MAX_CONTENT {
        return Err(StoreError::TooLarge);
    }
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|_| StoreError::KeyUnavailable)?;
    getrandom::fill(&mut nonce).map_err(|_| StoreError::KeyUnavailable)?;
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&ITERATIONS.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&(plaintext.len() as u64).to_be_bytes());
    let key = derive_key(password.as_bytes(), &salt, ITERATIONS);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| StoreError::KeyUnavailable)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| StoreError::IntegrityFailed)?;
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

/// Authenticates and decrypts a bounded PCRYBK01 backup.
pub fn open(password: &str, backup: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    validate_password(password)?;
    if backup.len() < HEADER_LEN + TAG_LEN
        || backup.len() > HEADER_LEN + MAX_CONTENT + TAG_LEN
        || &backup[..8] != MAGIC
    {
        return Err(StoreError::IntegrityFailed);
    }
    let iterations = u32::from_be_bytes(
        backup[8..12]
            .try_into()
            .map_err(|_| StoreError::IntegrityFailed)?,
    );
    if !(ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err(StoreError::IntegrityFailed);
    }
    let salt = &backup[12..12 + SALT_LEN];
    let nonce = &backup[12 + SALT_LEN..12 + SALT_LEN + NONCE_LEN];
    let size = u64::from_be_bytes(
        backup[HEADER_LEN - 8..HEADER_LEN]
            .try_into()
            .map_err(|_| StoreError::IntegrityFailed)?,
    );
    if usize::try_from(size).ok() != Some(backup.len() - HEADER_LEN - TAG_LEN) {
        return Err(StoreError::IntegrityFailed);
    }
    let key = derive_key(password.as_bytes(), salt, iterations);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| StoreError::KeyUnavailable)?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &backup[HEADER_LEN..],
                aad: &backup[..HEADER_LEN],
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| StoreError::IntegrityFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_matches_known_sha256_vectors() {
        assert_eq!(
            derive_key(b"password", b"salt", 1).as_ref(),
            &[
                0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4,
                0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c,
                0xb7, 0x0b, 0xe1, 0x7b,
            ]
        );
        assert_eq!(
            derive_key(b"password", b"salt", 2).as_ref(),
            &[
                0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3, 0x2d, 0x0a, 0xdf, 0xf9, 0x28, 0xf0,
                0x6d, 0xd0, 0x2a, 0x30, 0x3f, 0x8e, 0xf3, 0xc2, 0x51, 0xdf, 0xd6, 0xe2, 0xd8, 0x5a,
                0x95, 0x47, 0x4c, 0x43,
            ]
        );
        assert_eq!(
            derive_key(b"fixture-passphrase", b"fixture-salt-123", ITERATIONS).as_ref(),
            &[
                0x8e, 0x00, 0x87, 0xfe, 0xe2, 0x95, 0xba, 0xed, 0xa2, 0xe2, 0x13, 0x58, 0x60, 0x32,
                0xf2, 0x03, 0xa2, 0x79, 0xfe, 0x94, 0x7e, 0x1b, 0xeb, 0xeb, 0x8c, 0x49, 0xcc, 0x30,
                0x23, 0x5b, 0xee, 0x7a,
            ]
        );
    }

    #[test]
    fn envelope_authenticates_header_and_content() {
        let backup = seal("fixture-passphrase", b"fixture-backup").unwrap();
        assert_eq!(&backup[..8], MAGIC);
        assert_eq!(
            open("fixture-passphrase", &backup).unwrap().as_slice(),
            b"fixture-backup"
        );
        assert_eq!(
            open("wrong-passphrase", &backup).err(),
            Some(StoreError::IntegrityFailed)
        );
        for offset in [11, 12, 28, HEADER_LEN] {
            let mut corrupted = backup.clone();
            corrupted[offset] ^= 1;
            assert_eq!(
                open("fixture-passphrase", &corrupted).err(),
                Some(StoreError::IntegrityFailed)
            );
        }
        assert!(seal("short", b"fixture").is_err());
        assert!(seal("fixture-passphrase", &vec![0; MAX_CONTENT + 1]).is_err());
        let mut oversized_iterations = backup;
        oversized_iterations[8..12].copy_from_slice(&(MAX_ITERATIONS + 1).to_be_bytes());
        assert_eq!(
            open("fixture-passphrase", &oversized_iterations).err(),
            Some(StoreError::IntegrityFailed)
        );
    }

    #[test]
    fn decrypts_independent_aes_gcm_envelope() {
        let hex = concat!(
            "50435259424b303100030d40000102030405060708090a0b0c0d0e0f",
            "101112131415161718191a1b000000000000000e",
            "38595ec942bcb4cef7b0d158ca7f54905aca23f8307deabb455a86e6da82",
        );
        let backup = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            open("fixture-passphrase", &backup).unwrap().as_slice(),
            b"fixture-backup"
        );
    }
}
