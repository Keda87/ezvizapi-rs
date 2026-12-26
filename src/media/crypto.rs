//! Camera media key and the AES-128-ECB block transform the camera format
//! mandates (`pyezvizapi/streaming/media/crypto.py`). ECB is not a general
//! encryption API here: it only undoes what the camera did.

use aes::cipher::{BlockCipherDecrypt, KeyInit};
use aes::Aes128;
use zeroize::Zeroizing;

pub const BLOCK: usize = 16;

/// The camera's AES key. Never printed or logged.
#[derive(Clone)]
pub struct MediaKey {
    cipher: Aes128,
}

impl MediaKey {
    /// Normalises the cloud's `encryptkey` as `media_aes_key` does: its UTF-8
    /// bytes, zero-padded or truncated to 16 bytes.
    pub fn from_camera_key(key: &str) -> Self {
        Self::from_bytes(key.as_bytes())
    }

    pub fn from_bytes(key: &[u8]) -> Self {
        // `Aes128` wipes its key schedule on drop (`zeroize` feature); the raw
        // key bytes are wiped here.
        let mut aes_key = Zeroizing::new([0u8; BLOCK]);
        let n = key.len().min(BLOCK);
        aes_key[..n].copy_from_slice(&key[..n]);
        // Borrowed, so no second unwiped copy of the key is made.
        let cipher = Aes128::new((&*aes_key).into());
        Self { cipher }
    }

    pub(crate) fn decrypt_block(&self, block: &[u8]) -> [u8; BLOCK] {
        let mut out: [u8; BLOCK] = block.try_into().expect("one 16-byte block");
        let mut array = out.into();
        self.cipher.decrypt_block(&mut array);
        out.copy_from_slice(&array);
        out
    }

    #[cfg(test)]
    pub(crate) fn encrypt_block(&self, block: &[u8]) -> [u8; BLOCK] {
        use aes::cipher::BlockCipherEncrypt;
        let mut out: [u8; BLOCK] = block.try_into().expect("one 16-byte block");
        let mut array = out.into();
        self.cipher.encrypt_block(&mut array);
        out.copy_from_slice(&array);
        out
    }
}

impl std::fmt::Debug for MediaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MediaKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_padded_or_truncated_to_sixteen_bytes() {
        let block = [7u8; BLOCK];
        let padded = MediaKey::from_camera_key("abc");
        let explicit = MediaKey::from_bytes(b"abc\0\0\0\0\0\0\0\0\0\0\0\0\0");
        assert_eq!(padded.encrypt_block(&block), explicit.encrypt_block(&block));
        let long = MediaKey::from_camera_key("0123456789abcdefTRAILING");
        let cut = MediaKey::from_camera_key("0123456789abcdef");
        assert_eq!(long.encrypt_block(&block), cut.encrypt_block(&block));
        assert_ne!(padded.encrypt_block(&block), cut.encrypt_block(&block));
    }

    #[test]
    fn aes128_known_answer() {
        // FIPS-197 appendix C.1.
        let key = MediaKey::from_bytes(&(0..16u8).collect::<Vec<_>>());
        let plain: Vec<u8> = (0..16u8).map(|i| i * 0x11).collect();
        let cipher = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        assert_eq!(key.decrypt_block(&cipher).to_vec(), plain);
        assert_eq!(key.encrypt_block(&plain), cipher);
    }

    #[test]
    fn debug_does_not_show_key_material() {
        assert_eq!(
            format!("{:?}", MediaKey::from_camera_key("secret")),
            "MediaKey(..)"
        );
    }
}
