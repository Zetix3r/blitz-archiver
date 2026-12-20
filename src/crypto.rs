use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{anyhow, bail, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use std::io::{Read, Write};
use zeroize::Zeroize;

pub const CRYPTO_HEADER_SIZE: u64 = 64;
pub const GCM_TAG_SIZE: usize = 16;

const KDF_ARGON2ID: u8 = 1;
const CIPHER_AES256_GCM: u8 = 1;

// Domyślne parametry Argon2id (zalecenia OWASP: 64 MiB, 3 iteracje, 4 wątki ~100 ms na CPU)
const DEFAULT_ARGON2_T: u16 = 3;
const DEFAULT_ARGON2_M_KIB: u32 = 65_536;
const DEFAULT_ARGON2_P: u32 = 4;

// Limity bezpieczeństwa przy odczycie z nieznanego pliku (ochrona przed DoS na pamięci)
const MAX_ARGON2_T: u16 = 32;
const MAX_ARGON2_M_KIB: u32 = 1_048_576; // 1 GiB
const MAX_ARGON2_P: u32 = 32;

const KEY_CHECK_PLAINTEXT: &[u8; 16] = b"BLITZ-KEY-CHECK!";

const DOMAIN_KEY_CHECK: u8 = 0x00;
const DOMAIN_BLOCK: u8 = 0x01;
const DOMAIN_INDEX: u8 = 0x02;

#[derive(Debug, Clone)]
pub struct CryptoHeader {
    pub kdf_id: u8,
    pub cipher_id: u8,
    pub argon2_t: u16,
    pub argon2_m_kib: u32,
    pub argon2_p: u32,
    pub salt: [u8; 16],
    pub nonce_prefix: [u8; 4],
    pub key_check_ct: [u8; 32],
}

impl CryptoHeader {
    pub fn params_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = self.kdf_id;
        out[1] = self.cipher_id;
        out[2..4].copy_from_slice(&self.argon2_t.to_le_bytes());
        out[4..8].copy_from_slice(&self.argon2_m_kib.to_le_bytes());
        out[8..12].copy_from_slice(&self.argon2_p.to_le_bytes());
        out[12..28].copy_from_slice(&self.salt);
        out[28..32].copy_from_slice(&self.nonce_prefix);
        out
    }

    pub fn write_to(&self, w: &mut impl Write) -> Result<()> {
        w.write_all(&self.params_bytes())?;
        w.write_all(&self.key_check_ct)?;
        Ok(())
    }

    pub fn read_from(r: &mut impl Read) -> Result<Self> {
        let mut buf = [0u8; 64];
        r.read_exact(&mut buf)?;
        let kdf_id = buf[0];
        let cipher_id = buf[1];
        if kdf_id != KDF_ARGON2ID {
            bail!("Nieobsługiwany algorytm KDF: {}", kdf_id);
        }
        if cipher_id != CIPHER_AES256_GCM {
            bail!("Nieobsługiwany algorytm szyfrowania: {}", cipher_id);
        }
        let argon2_t = u16::from_le_bytes(buf[2..4].try_into().unwrap());
        let argon2_m_kib = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let argon2_p = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        if argon2_t == 0
            || argon2_t > MAX_ARGON2_T
            || argon2_m_kib < 8
            || argon2_m_kib > MAX_ARGON2_M_KIB
            || argon2_p == 0
            || argon2_p > MAX_ARGON2_P
        {
            bail!("Nieprawidłowe parametry Argon2id w nagłówku archiwum");
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&buf[12..28]);
        let mut nonce_prefix = [0u8; 4];
        nonce_prefix.copy_from_slice(&buf[28..32]);
        let mut key_check_ct = [0u8; 32];
        key_check_ct.copy_from_slice(&buf[32..64]);

        Ok(Self {
            kdf_id,
            cipher_id,
            argon2_t,
            argon2_m_kib,
            argon2_p,
            salt,
            nonce_prefix,
            key_check_ct,
        })
    }
}

/// Klucz AES-256-GCM współdzielony bezpiecznie między wątkami roboczymi (Arc<ArchiveKey>).
pub struct ArchiveKey {
    cipher: Aes256Gcm,
    nonce_prefix: [u8; 4],
}

impl Drop for ArchiveKey {
    fn drop(&mut self) {
        self.nonce_prefix.zeroize();
        // `self.cipher` (Aes256Gcm) automatycznie zeruje podklucze AES/GHASH przy Drop (feature "zeroize")
    }
}

impl ArchiveKey {
    /// Generuje losową sól i prefiks nonce (CSPRNG), wyprowadza klucz przez Argon2id
    /// oraz buduje uwierzytelniony nagłówek `CryptoHeader`.
    pub fn create_new(password: &str, header_aad: &[u8; 12]) -> Result<(Self, CryptoHeader)> {
        if password.is_empty() {
            bail!("Hasło nie może być puste.");
        }
        let mut salt = [0u8; 16];
        let mut nonce_prefix = [0u8; 4];
        getrandom::getrandom(&mut salt)
            .map_err(|e| anyhow!("Błąd generatora losowego (salt): {}", e))?;
        getrandom::getrandom(&mut nonce_prefix)
            .map_err(|e| anyhow!("Błąd generatora losowego (nonce): {}", e))?;

        Self::create_with_params(
            password,
            header_aad,
            DEFAULT_ARGON2_T,
            DEFAULT_ARGON2_M_KIB,
            DEFAULT_ARGON2_P,
            salt,
            nonce_prefix,
        )
    }

    fn create_with_params(
        password: &str,
        header_aad: &[u8; 12],
        t_cost: u16,
        m_cost_kib: u32,
        p_cost: u32,
        salt: [u8; 16],
        nonce_prefix: [u8; 4],
    ) -> Result<(Self, CryptoHeader)> {
        let mut raw_key = derive_key_argon2id(password, &salt, t_cost, m_cost_kib, p_cost)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&raw_key));
        raw_key.zeroize();

        let key = Self {
            cipher,
            nonce_prefix,
        };

        let mut hdr = CryptoHeader {
            kdf_id: KDF_ARGON2ID,
            cipher_id: CIPHER_AES256_GCM,
            argon2_t: t_cost,
            argon2_m_kib: m_cost_kib,
            argon2_p: p_cost,
            salt,
            nonce_prefix,
            key_check_ct: [0u8; 32],
        };

        let aad = build_key_check_aad(header_aad, &hdr.params_bytes());
        let nonce_bytes = key.make_nonce(DOMAIN_KEY_CHECK, 0);
        let ct = key
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: KEY_CHECK_PLAINTEXT,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("Błąd szyfrowania bloku weryfikacyjnego"))?;
        hdr.key_check_ct.copy_from_slice(&ct);

        Ok((key, hdr))
    }

    /// Wyprowadza klucz z podanego hasła i natychmiast weryfikuje go względem `CryptoHeader`.
    pub fn unlock(password: &str, header_aad: &[u8; 12], hdr: &CryptoHeader) -> Result<Self> {
        if password.is_empty() {
            bail!("Podaj hasło do archiwum.");
        }
        let mut raw_key = derive_key_argon2id(
            password,
            &hdr.salt,
            hdr.argon2_t,
            hdr.argon2_m_kib,
            hdr.argon2_p,
        )?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&raw_key));
        raw_key.zeroize();

        let key = Self {
            cipher,
            nonce_prefix: hdr.nonce_prefix,
        };

        let aad = build_key_check_aad(header_aad, &hdr.params_bytes());
        let nonce_bytes = key.make_nonce(DOMAIN_KEY_CHECK, 0);
        let pt = key
            .cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &hdr.key_check_ct,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("Nieprawidłowe hasło lub uszkodzony nagłówek archiwum."))?;

        if pt.as_slice() != KEY_CHECK_PLAINTEXT {
            bail!("Nieprawidłowe hasło lub uszkodzony nagłówek archiwum.");
        }

        Ok(key)
    }

    #[inline]
    fn make_nonce(&self, domain: u8, item_id: u32) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&self.nonce_prefix);
        n[4] = domain;
        // bajty 5..8 = 0 (rezerwa)
        n[8..12].copy_from_slice(&item_id.to_le_bytes());
        n
    }

    pub fn encrypt_block(&self, block_id: u32, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce_bytes = self.make_nonce(DOMAIN_BLOCK, block_id);
        self.cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| anyhow!("Błąd szyfrowania AES-256-GCM w bloku #{}", block_id))
    }

    pub fn decrypt_block(&self, block_id: u32, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < GCM_TAG_SIZE {
            bail!("Uszkodzony zaszyfrowany blok #{}", block_id);
        }
        let nonce_bytes = self.make_nonce(DOMAIN_BLOCK, block_id);
        self.cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| {
                anyhow!(
                    "Błąd uwierzytelniania AES-256-GCM w bloku #{} (złe hasło lub uszkodzone dane).",
                    block_id
                )
            })
    }

    pub fn encrypt_index(&self, block_count: u32, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut aad = [0u8; 12];
        aad[0..8].copy_from_slice(b"BLZ3-IDX");
        aad[8..12].copy_from_slice(&block_count.to_le_bytes());
        let nonce_bytes = self.make_nonce(DOMAIN_INDEX, 0);
        self.cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("Błąd szyfrowania indeksu archiwum"))
    }

    pub fn decrypt_index(&self, block_count: u32, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < GCM_TAG_SIZE {
            bail!("Uszkodzony zaszyfrowany indeks archiwum");
        }
        let mut aad = [0u8; 12];
        aad[0..8].copy_from_slice(b"BLZ3-IDX");
        aad[8..12].copy_from_slice(&block_count.to_le_bytes());
        let nonce_bytes = self.make_nonce(DOMAIN_INDEX, 0);
        self.cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("Nieprawidłowe hasło lub uszkodzony indeks archiwum."))
    }
}

pub fn build_block_aad(
    block_id: u32,
    uncompressed_size: u32,
    codec_id: u8,
    filter_id: u8,
    block_flags: u16,
) -> [u8; 16] {
    let mut aad = [0u8; 16];
    aad[0..4].copy_from_slice(b"BLZB");
    aad[4..8].copy_from_slice(&block_id.to_le_bytes());
    aad[8..12].copy_from_slice(&uncompressed_size.to_le_bytes());
    aad[12] = codec_id;
    aad[13] = filter_id;
    aad[14..16].copy_from_slice(&block_flags.to_le_bytes());
    aad
}

fn build_key_check_aad(header_aad: &[u8; 12], params_bytes: &[u8; 32]) -> [u8; 52] {
    let mut aad = [0u8; 52];
    aad[0..8].copy_from_slice(b"BLZ3-CHK");
    aad[8..20].copy_from_slice(header_aad);
    aad[20..52].copy_from_slice(params_bytes);
    aad
}

fn derive_key_argon2id(
    password: &str,
    salt: &[u8; 16],
    t_cost: u16,
    m_cost_kib: u32,
    p_cost: u32,
) -> Result<[u8; 32]> {
    let params = Params::new(m_cost_kib, t_cost as u32, p_cost, Some(32))
        .map_err(|e| anyhow!("Nieprawidłowe parametry Argon2id: {}", e))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|e| anyhow!("Błąd wyprowadzania klucza Argon2id: {}", e))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper_resistance() {
        let header_aad = *b"BLZ3\x03\x00\x03\x00\x00\x00\x40\x00";
        let (key, hdr) = ArchiveKey::create_with_params(
            "TajneHaslo123!",
            &header_aad,
            1,
            4096,
            1,
            [7u8; 16],
            [1, 2, 3, 4],
        )
        .unwrap();

        // Serializacja i deserializacja nagłówka
        let mut raw_hdr = Vec::new();
        hdr.write_to(&mut raw_hdr).unwrap();
        assert_eq!(raw_hdr.len(), CRYPTO_HEADER_SIZE as usize);
        let parsed_hdr = CryptoHeader::read_from(&mut raw_hdr.as_slice()).unwrap();

        // Poprawne hasło odblokowuje klucz
        let unlocked = ArchiveKey::unlock("TajneHaslo123!", &header_aad, &parsed_hdr).unwrap();

        // Błędne hasło natychmiast odrzucone
        assert!(ArchiveKey::unlock("ZleHaslo", &header_aad, &parsed_hdr).is_err());

        // Podmiana flag w ArchiveHeader odrzucona przez AAD
        let mut bad_header_aad = header_aad;
        bad_header_aad[6] ^= 0x02;
        assert!(ArchiveKey::unlock("TajneHaslo123!", &bad_header_aad, &parsed_hdr).is_err());

        // Szyfrowanie i deszyfrowanie bloku z AAD
        let aad = build_block_aad(5, 1024, 3, 1, 0);
        let msg = b"Tajna zawartosc bloku kompresji BLITZ";
        let ct = key.encrypt_block(5, &aad, msg).unwrap();
        assert_eq!(ct.len(), msg.len() + GCM_TAG_SIZE);
        let pt = unlocked.decrypt_block(5, &aad, &ct).unwrap();
        assert_eq!(pt, msg);

        // Podmiana block_id albo bitu w szyfrogramie natychmiast odrzucona
        assert!(unlocked.decrypt_block(6, &aad, &ct).is_err());
        let bad_aad = build_block_aad(5, 1024, 1, 1, 0);
        assert!(unlocked.decrypt_block(5, &bad_aad, &ct).is_err());
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x80;
        assert!(unlocked.decrypt_block(5, &aad, &bad_ct).is_err());

        // Szyfrowanie indeksu
        let idx_ct = key.encrypt_index(42, b"index-payload").unwrap();
        assert_eq!(
            unlocked.decrypt_index(42, &idx_ct).unwrap(),
            b"index-payload"
        );
        assert!(unlocked.decrypt_index(43, &idx_ct).is_err());

        // Puste hasło musi zostać odrzucone
        assert!(ArchiveKey::create_new("", &header_aad).is_err());
        assert!(ArchiveKey::unlock("", &header_aad, &parsed_hdr).is_err());

        // Hasło Unicode (polskie znaki + emoji) oraz unikalność nonce per blok
        let unicode_pw = "Zażółć_gęślą_jaźń_🔥🚀_2026!";
        let (ukey, uhdr) = ArchiveKey::create_with_params(
            unicode_pw,
            &header_aad,
            1,
            4096,
            1,
            [9u8; 16],
            [5, 6, 7, 8],
        )
        .unwrap();
        let u_unlocked = ArchiveKey::unlock(unicode_pw, &header_aad, &uhdr).unwrap();
        let aad0 = build_block_aad(0, 100, 3, 0, 0);
        let aad1 = build_block_aad(1, 100, 3, 0, 0);
        let ct0 = ukey.encrypt_block(0, &aad0, b"identyczne-dane-bloku").unwrap();
        let ct1 = ukey.encrypt_block(1, &aad1, b"identyczne-dane-bloku").unwrap();
        assert_ne!(ct0, ct1, "Identyczne dane w różnych blokach muszą dawać różne szyfrogramy");
        // Podmiana bloku (filter_id / block_id / AAD)
        let bad_filter_aad = build_block_aad(0, 100, 3, 2, 0);
        assert!(u_unlocked.decrypt_block(0, &bad_filter_aad, &ct0).is_err());
        assert!(u_unlocked.decrypt_block(0, &aad0, &ct1).is_err());
        assert!(u_unlocked.decrypt_block(1, &aad1, &ct0).is_err());
    }
}
