//! Pure-Rust standard-library cryptographic primitives.
//!
//! Implements FIPS 180-4 (SHA-256 / SHA-512), RFC 2104 / 4231 (HMAC-SHA256),
//! RFC 5869 (HKDF-SHA256), RFC 8439 (ChaCha20-Poly1305 AEAD), and
//! RFC 8032 (Ed25519 signatures) with zero external crate dependencies.

use std::fmt;
use std::hint::black_box;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::OnceLock;

/// Error returned by cryptographic operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoError(pub String);

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for CryptoError {}

/// Sensitive byte buffer that volatile-zeroizes its backing storage on drop.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<redacted len={}>)", self.0.len())
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
        // Also wipe unused spare capacity left by prior truncations.
        for slot in self.0.spare_capacity_mut() {
            // SAFETY: `slot` points to valid, aligned, exclusively owned allocation bytes.
            unsafe {
                ptr::write_volatile(slot.as_mut_ptr(), 0u8);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

pub(crate) fn zeroize_slice(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusively borrowed mutable reference.
        unsafe {
            ptr::write_volatile(byte, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_u32_slice(buf: &mut [u32]) {
    for word in buf.iter_mut() {
        // SAFETY: `word` is a valid, aligned, exclusively borrowed mutable reference.
        unsafe {
            ptr::write_volatile(word, 0u32);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_u64_slice(buf: &mut [u64]) {
    for word in buf.iter_mut() {
        // SAFETY: `word` is a valid, aligned, exclusively borrowed mutable reference.
        unsafe {
            ptr::write_volatile(word, 0u64);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Constant-time byte-slice equality check with per-iteration optimization barriers.
///
/// For variable-length secrets (e.g., operator keys or bearer tokens), prefer
/// [`ct_eq_hashed`] so input lengths are not leaked via loop iteration count.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff: usize = black_box(a.len() ^ b.len());
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        diff |= black_box((a[i] ^ b[i]) as usize);
    }
    black_box(diff) == 0
}

/// Constant-time equality check for variable-length secrets via SHA-256 digests.
pub fn ct_eq_hashed(a: &[u8], b: &[u8]) -> bool {
    let mut ha = sha256(a);
    let mut hb = sha256(b);
    let eq = ct_eq(&ha, &hb);
    zeroize_slice(&mut ha);
    zeroize_slice(&mut hb);
    eq
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Encode bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Result<u8, CryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CryptoError(format!("invalid hex byte: 0x{b:02x}"))),
    }
}

/// Decode a strict hexadecimal string (even length, ASCII hex digits only).
pub fn hex_decode(s: &str) -> Result<Vec<u8>, CryptoError> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(CryptoError("hex string must have even length".to_string()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Fill `out` with OS CSPRNG bytes (Linux `getrandom(2)` with `/dev/urandom`
/// `ENOSYS` fallback; Windows `BCryptGenRandom`). Fails closed on error.
pub fn random_bytes(out: &mut [u8]) -> Result<(), CryptoError> {
    crate::platform::random_bytes(out).map_err(CryptoError)
}

/// Return `num_bytes` of OS CSPRNG entropy wrapped in zeroizing [`SecretBytes`].
pub fn random_secret(num_bytes: usize) -> Result<SecretBytes, CryptoError> {
    let mut buf = vec![0u8; num_bytes];
    random_bytes(&mut buf)?;
    Ok(SecretBytes::new(buf))
}

/// Return `num_bytes` of OS CSPRNG entropy encoded as lowercase hex.
pub fn random_hex(num_bytes: usize) -> Result<String, CryptoError> {
    let mut buf = vec![0u8; num_bytes];
    random_bytes(&mut buf)?;
    let encoded = hex_encode(&buf);
    zeroize_slice(&mut buf);
    Ok(encoded)
}

// ============================================================================
// SHA-256 (FIPS 180-4)
// ============================================================================

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
pub(crate) struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub(crate) fn new() -> Self {
        Self {
            state: SHA256_H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub(crate) fn finalize(mut self) -> [u8; 32] {
        let bit_len = (self.total_len as u128).wrapping_mul(8) as u64;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        zeroize_u32_slice(&mut self.state);
        zeroize_slice(&mut self.buf);
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
        zeroize_u32_slice(&mut w);
        let mut regs = [a, b, c, d, e, f, g, h];
        zeroize_u32_slice(&mut regs);
    }
}

/// Compute SHA-256 digest (FIPS 180-4).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Compute lowercase hex-encoded SHA-256 digest.
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

// ============================================================================
// HMAC-SHA256 (RFC 2104 / RFC 4231) & HKDF-SHA256 (RFC 5869)
// ============================================================================

/// Compute HMAC-SHA256(key, data).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let mut inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    let out = outer.finalize();

    zeroize_slice(&mut inner_digest);
    zeroize_slice(&mut key_block);
    zeroize_slice(&mut ipad);
    zeroize_slice(&mut opad);
    out
}

/// Fallible HKDF-SHA256 key derivation (RFC 5869).
///
/// Returns an error if `out.len()` exceeds `255 * 32` (8160) bytes.
pub fn try_hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    if out.is_empty() {
        return Ok(());
    }
    if out.len() > 255 * 32 {
        return Err(CryptoError(format!(
            "HKDF-SHA256 output length {} exceeds RFC 5869 maximum of 8160 bytes",
            out.len()
        )));
    }
    let zero_salt = [0u8; 32];
    let salt_eff = if salt.is_empty() { &zero_salt } else { salt };
    let mut prk = hmac_sha256(salt_eff, ikm);

    let mut prev = [0u8; 32];
    let mut prev_len = 0usize;
    let mut offset = 0usize;
    let mut counter = 1u8;

    while offset < out.len() {
        let mut t_input = Vec::with_capacity(prev_len + info.len() + 1);
        t_input.extend_from_slice(&prev[..prev_len]);
        t_input.extend_from_slice(info);
        t_input.push(counter);
        prev = hmac_sha256(&prk, &t_input);
        prev_len = 32;
        zeroize_slice(&mut t_input);

        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&prev[..take]);
        offset += take;
        counter = counter.wrapping_add(1);
    }

    zeroize_slice(&mut prk);
    zeroize_slice(&mut prev);
    Ok(())
}

/// Derive key material using HKDF-SHA256 (RFC 5869).
///
/// Per RFC 5869 §2.3, `out.len()` must not exceed `255 * 32` (8160) bytes.
/// For untrusted output lengths, use [`try_hkdf_sha256`].
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    assert!(
        try_hkdf_sha256(salt, ikm, info, out).is_ok(),
        "HKDF-SHA256 output length {} exceeds RFC 5869 maximum of 8160 bytes",
        out.len()
    );
}

// ============================================================================
// SHA-512 (FIPS 180-4) — used internally by Ed25519 (RFC 8032)
// ============================================================================

const SHA512_H0: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u128,
}

impl Sha512 {
    fn new() -> Self {
        Self {
            state: SHA512_H0,
            buf: [0u8; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u128);
        if self.buf_len > 0 {
            let need = 128 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..128].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 128 {
            let mut block = [0u8; 128];
            block.copy_from_slice(&data[..128]);
            self.compress(&block);
            data = &data[128..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            for b in &mut self.buf[self.buf_len..128] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..112] {
            *b = 0;
        }
        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 64];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
        }
        zeroize_u64_slice(&mut self.state);
        zeroize_slice(&mut self.buf);
        out
    }

    fn compress(&mut self, block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                block[i * 8],
                block[i * 8 + 1],
                block[i * 8 + 2],
                block[i * 8 + 3],
                block[i * 8 + 4],
                block[i * 8 + 5],
                block[i * 8 + 6],
                block[i * 8 + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
        zeroize_u64_slice(&mut w);
        let mut regs = [a, b, c, d, e, f, g, h];
        zeroize_u64_slice(&mut regs);
    }
}

fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

// ============================================================================
// ChaCha20-Poly1305 AEAD (RFC 8439)
// ============================================================================

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for i in 0..8 {
        state[4 + i] =
            u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }

    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(state[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    zeroize_u32_slice(&mut working);
    zeroize_u32_slice(&mut state);
    out
}

const CHACHA20_MAX_LEN_BYTES: u64 = (u32::MAX as u64) * 64;

fn chacha20_xor(
    key: &[u8; 32],
    initial_counter: u32,
    nonce: &[u8; 12],
    input: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if (input.len() as u64) > CHACHA20_MAX_LEN_BYTES {
        return Err(CryptoError(
            "ChaCha20 input exceeds RFC 8439 32-bit block counter limit".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(input.len());
    let mut counter = initial_counter;
    let total_chunks = input.len().div_ceil(64);
    for (idx, chunk) in input.chunks(64).enumerate() {
        let mut keystream = chacha20_block(key, counter, nonce);
        for (b, ks) in chunk.iter().zip(keystream.iter()) {
            out.push(b ^ ks);
        }
        zeroize_slice(&mut keystream);
        if idx + 1 < total_chunks {
            counter = counter.checked_add(1).ok_or_else(|| {
                CryptoError("ChaCha20 block counter overflow (would reuse keystream)".to_string())
            })?;
        }
    }
    Ok(out)
}

struct Poly1305 {
    r: [u64; 5],
    s: [u8; 16],
    h: [u64; 5],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&key[..16]);
        r_bytes[3] &= 15;
        r_bytes[7] &= 15;
        r_bytes[11] &= 15;
        r_bytes[15] &= 15;
        r_bytes[4] &= 252;
        r_bytes[8] &= 252;
        r_bytes[12] &= 252;

        let mask26 = 0x03ff_ffffu64;
        let r0 =
            u32::from_le_bytes([r_bytes[0], r_bytes[1], r_bytes[2], r_bytes[3]]) as u64 & mask26;
        let r1 = (u32::from_le_bytes([r_bytes[3], r_bytes[4], r_bytes[5], r_bytes[6]]) as u64 >> 2)
            & mask26;
        let r2 = (u32::from_le_bytes([r_bytes[6], r_bytes[7], r_bytes[8], r_bytes[9]]) as u64 >> 4)
            & mask26;
        let r3 = (u32::from_le_bytes([r_bytes[9], r_bytes[10], r_bytes[11], r_bytes[12]]) as u64
            >> 6)
            & mask26;
        let r4 = (u32::from_le_bytes([r_bytes[12], r_bytes[13], r_bytes[14], r_bytes[15]]) as u64
            >> 8)
            & mask26;

        let mut s = [0u8; 16];
        s.copy_from_slice(&key[16..32]);
        zeroize_slice(&mut r_bytes);

        Self {
            r: [r0, r1, r2, r3, r4],
            s,
            h: [0u64; 5],
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; 16], is_final_partial: bool) {
        let mask26 = 0x03ff_ffffu64;
        let hibit = if is_final_partial { 0u64 } else { 1u64 << 24 };

        let t0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) as u64 & mask26;
        let t1 =
            (u32::from_le_bytes([block[3], block[4], block[5], block[6]]) as u64 >> 2) & mask26;
        let t2 =
            (u32::from_le_bytes([block[6], block[7], block[8], block[9]]) as u64 >> 4) & mask26;
        let t3 =
            (u32::from_le_bytes([block[9], block[10], block[11], block[12]]) as u64 >> 6) & mask26;
        let t4 =
            (u32::from_le_bytes([block[12], block[13], block[14], block[15]]) as u64 >> 8) | hibit;

        let h0 = (self.h[0] + t0) as u128;
        let h1 = (self.h[1] + t1) as u128;
        let h2 = (self.h[2] + t2) as u128;
        let h3 = (self.h[3] + t3) as u128;
        let h4 = (self.h[4] + t4) as u128;

        let r0 = self.r[0] as u128;
        let r1 = self.r[1] as u128;
        let r2 = self.r[2] as u128;
        let r3 = self.r[3] as u128;
        let r4 = self.r[4] as u128;

        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let mut d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mask128 = mask26 as u128;
        let mut c = d0 >> 26;
        d0 &= mask128;
        d1 += c;
        c = d1 >> 26;
        d1 &= mask128;
        d2 += c;
        c = d2 >> 26;
        d2 &= mask128;
        d3 += c;
        c = d3 >> 26;
        d3 &= mask128;
        d4 += c;
        c = d4 >> 26;
        d4 &= mask128;
        d0 += c * 5;
        c = d0 >> 26;
        d0 &= mask128;
        d1 += c;

        self.h = [d0 as u64, d1 as u64, d2 as u64, d3 as u64, d4 as u64];
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let need = 16 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..16].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.process_block(&block, false);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 16 {
            let mut block = [0u8; 16];
            block.copy_from_slice(&data[..16]);
            self.process_block(&block, false);
            data = &data[16..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let mut block = [0u8; 16];
            block[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            block[self.buf_len] = 1;
            self.process_block(&block, true);
            self.buf_len = 0;
        }

        let mask26 = 0x03ff_ffffu64;
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;

        let mut c = h1 >> 26;
        h1 &= mask26;
        h2 += c;
        c = h2 >> 26;
        h2 &= mask26;
        h3 += c;
        c = h3 >> 26;
        h3 &= mask26;
        h4 += c;
        c = h4 >> 26;
        h4 &= mask26;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= mask26;
        h1 += c;

        // Constant-time conditional subtraction of p = 2^130 - 5.
        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= mask26;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= mask26;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= mask26;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= mask26;
        let mut g4 = h4 + c;
        c = g4 >> 26;
        g4 &= mask26;

        let mask = 0u64.wrapping_sub(c);
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        let h_lo: u128 = (h0 as u128)
            | ((h1 as u128) << 26)
            | ((h2 as u128) << 52)
            | ((h3 as u128) << 78)
            | ((h4 as u128) << 104);
        let s_lo = u128::from_le_bytes(self.s);
        let tag = h_lo.wrapping_add(s_lo).to_le_bytes();

        zeroize_u64_slice(&mut self.r);
        zeroize_u64_slice(&mut self.h);
        zeroize_slice(&mut self.s);
        zeroize_slice(&mut self.buf);
        tag
    }
}

fn poly1305_aead_tag(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(otk);
    let zeros = [0u8; 16];
    mac.update(aad);
    let aad_rem = aad.len() % 16;
    if aad_rem != 0 {
        mac.update(&zeros[..16 - aad_rem]);
    }
    mac.update(ciphertext);
    let ct_rem = ciphertext.len() % 16;
    if ct_rem != 0 {
        mac.update(&zeros[..16 - ct_rem]);
    }
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.finalize()
}

/// Fallible ChaCha20-Poly1305 encryption (RFC 8439), checking the 32-bit
/// block counter limit so counter wrap cannot reuse the Poly1305 one-time key.
pub fn try_chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut poly_block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&poly_block[..32]);
    zeroize_slice(&mut poly_block);

    let mut out = chacha20_xor(key, 1, nonce, plaintext)?;
    let tag = poly1305_aead_tag(&otk, aad, &out);
    zeroize_slice(&mut otk);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Encrypt with ChaCha20-Poly1305 (RFC 8439), returning `ciphertext || 16-byte tag`.
///
/// For untrusted or arbitrarily large inputs, prefer [`try_chacha20_poly1305_encrypt`].
pub fn chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    assert!(
        (plaintext.len() as u64) <= CHACHA20_MAX_LEN_BYTES,
        "ChaCha20 plaintext exceeds RFC 8439 block counter limit"
    );
    try_chacha20_poly1305_encrypt(key, nonce, aad, plaintext).unwrap_or_default()
}

/// Decrypt and authenticate with ChaCha20-Poly1305 (RFC 8439).
///
/// Uses constant-time tag verification before returning plaintext.
pub fn chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ciphertext_and_tag.len() < 16 {
        return Err(CryptoError(
            "ChaCha20-Poly1305 ciphertext shorter than 16-byte tag".to_string(),
        ));
    }
    let split = ciphertext_and_tag.len() - 16;
    let ciphertext = &ciphertext_and_tag[..split];
    let provided_tag = &ciphertext_and_tag[split..];

    let mut poly_block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&poly_block[..32]);
    zeroize_slice(&mut poly_block);

    let expected_tag = poly1305_aead_tag(&otk, aad, ciphertext);
    zeroize_slice(&mut otk);

    if !ct_eq(&expected_tag, provided_tag) {
        return Err(CryptoError(
            "ChaCha20-Poly1305 authentication tag mismatch".to_string(),
        ));
    }
    chacha20_xor(key, 1, nonce, ciphertext)
}

/// Decrypt and authenticate with ChaCha20-Poly1305, returning automatically
/// zeroized [`SecretBytes`].
pub fn chacha20_poly1305_decrypt_secret(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<SecretBytes, CryptoError> {
    chacha20_poly1305_decrypt(key, nonce, aad, ciphertext_and_tag).map(SecretBytes::new)
}

// ============================================================================
// Ed25519 (RFC 8032)
// ============================================================================

/// Ed25519 signing keypair with automatic volatile zeroization of `seed` on drop.
pub struct Ed25519Keypair {
    pub seed: [u8; 32],
    pub public_key: [u8; 32],
}

impl fmt::Debug for Ed25519Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Keypair")
            .field("seed", &"<redacted>")
            .field("public_key", &hex_encode(&self.public_key))
            .finish()
    }
}

impl Drop for Ed25519Keypair {
    fn drop(&mut self) {
        zeroize_slice(&mut self.seed);
    }
}

impl Ed25519Keypair {
    /// Sign `msg` using RFC 8032 Ed25519.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let mut h = sha512(&[&self.seed]);
        let mut a = [0u8; 32];
        a.copy_from_slice(&h[..32]);
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        let mut prefix = [0u8; 32];
        prefix.copy_from_slice(&h[32..64]);
        zeroize_slice(&mut h);

        let mut r_hash = sha512(&[&prefix, msg]);
        let mut r = scalar_reduce_64(&r_hash);
        zeroize_slice(&mut r_hash);
        zeroize_slice(&mut prefix);

        let big_r = point_compress(&scalar_mul_base(&r));
        let mut k_hash = sha512(&[&big_r, &self.public_key, msg]);
        let mut k = scalar_reduce_64(&k_hash);
        zeroize_slice(&mut k_hash);

        let s = scalar_mul_add(&k, &a, &r);
        zeroize_slice(&mut a);
        zeroize_slice(&mut r);
        zeroize_slice(&mut k);

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&big_r);
        sig[32..].copy_from_slice(&s);
        sig
    }

    pub fn public_hex(&self) -> String {
        hex_encode(&self.public_key)
    }

    pub fn seed_hex(&self) -> String {
        hex_encode(&self.seed)
    }

    /// Return a copy of the private seed wrapped in automatically zeroized [`SecretBytes`].
    pub fn seed_secret(&self) -> SecretBytes {
        SecretBytes::new(self.seed.to_vec())
    }
}

/// Derive an Ed25519 keypair deterministically from a 32-byte seed.
pub fn ed25519_keypair_from_seed(seed: &[u8; 32]) -> Ed25519Keypair {
    let mut h = sha512(&[seed]);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    zeroize_slice(&mut h);

    let public_key = point_compress(&scalar_mul_base(&a));
    zeroize_slice(&mut a);

    Ed25519Keypair {
        seed: *seed,
        public_key,
    }
}

/// Generate a fresh Ed25519 keypair using OS randomness.
pub fn ed25519_generate_keypair() -> Result<Ed25519Keypair, CryptoError> {
    let mut seed = [0u8; 32];
    random_bytes(&mut seed)?;
    let kp = ed25519_keypair_from_seed(&seed);
    zeroize_slice(&mut seed);
    Ok(kp)
}

/// Verify an RFC 8032 Ed25519 signature.
///
/// Rejects non-canonical `S >= L`, non-canonical point encodings, invalid points,
/// and small-order public keys (`[8]A == O`).
pub fn ed25519_verify(public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    s_bytes.copy_from_slice(&sig[32..]);

    if !scalar_is_canonical(&s_bytes) {
        return false;
    }

    let Some(big_a) = point_decompress(public_key) else {
        return false;
    };
    // Reject small-order public keys (including the identity point).
    if point_is_identity(&point_mul_8(&big_a)) {
        return false;
    }
    let Some(big_r) = point_decompress(&r_bytes) else {
        return false;
    };
    // Reject small-order R points ([8]R == O) to match strict Ed25519 verification.
    if point_is_identity(&point_mul_8(&big_r)) {
        return false;
    }

    let k_hash = sha512(&[&r_bytes, public_key, msg]);
    let k = scalar_reduce_64(&k_hash);

    let lhs = scalar_mul_base(&s_bytes);
    let rhs = point_add(&big_r, &scalar_mul(&big_a, &k));

    let lhs_enc = point_compress(&lhs);
    let rhs_enc = point_compress(&rhs);
    ct_eq(&lhs_enc, &rhs_enc)
}

// --- GF(2^255 - 19) field arithmetic in radix 2^51 ---

const FE_MASK: u64 = (1u64 << 51) - 1;
const FE_ZERO: Fe = [0; 5];
const FE_ONE: Fe = [1, 0, 0, 0, 0];

// p = 2^255 - 19 in little-endian bytes.
const P_BYTES: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

// p - 2 = 2^255 - 21 in little-endian bytes.
const P_MINUS_2_BYTES: [u8; 32] = [
    0xeb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

// (p - 5) / 8 = 2^252 - 3 in little-endian bytes.
const P_MINUS_5_DIV_8_BYTES: [u8; 32] = [
    0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f,
];

// (p - 1) / 4 = 2^253 - 5 in little-endian bytes.
const P_MINUS_1_DIV_4_BYTES: [u8; 32] = [
    0xfb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1f,
];

// Group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian).
const L_LIMBS: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

type Fe = [u64; 5];

#[derive(Clone, Copy)]
struct ExtPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

struct CurveConstants {
    d: Fe,
    d2: Fe,
    sqrt_m1: Fe,
    base: ExtPoint,
}

fn curve_constants() -> &'static CurveConstants {
    static CONSTANTS: OnceLock<CurveConstants> = OnceLock::new();
    CONSTANTS.get_or_init(|| {
        // d = -121665 / 121666 mod p (RFC 8032 §5.1)
        let d = fe_mul(
            &fe_neg(&fe_from_u64(121_665)),
            &fe_inv(&fe_from_u64(121_666)),
        );
        let d2 = fe_add(&d, &d);
        // sqrt(-1) = 2^((p - 1) / 4) mod p
        let sqrt_m1 = fe_pow_le(&fe_from_u64(2), &P_MINUS_1_DIV_4_BYTES);
        // Base point B has y = 4/5 mod p and even x (RFC 8032 §5.1)
        let by = fe_mul(&fe_from_u64(4), &fe_inv(&fe_from_u64(5)));
        let by_bytes = fe_to_bytes(&by);
        let constants = CurveConstants {
            d,
            d2,
            sqrt_m1,
            base: ExtPoint {
                x: FE_ZERO,
                y: FE_ONE,
                z: FE_ONE,
                t: FE_ZERO,
            },
        };
        let bx = match recover_x_with(&by, 0, &constants.d, &constants.sqrt_m1) {
            Some(x) => x,
            None => FE_ZERO,
        };
        debug_assert!(recover_x_with(&by, 0, &constants.d, &constants.sqrt_m1).is_some());
        debug_assert_eq!(by_bytes[31] & 0x80, 0);
        CurveConstants {
            d: constants.d,
            d2: constants.d2,
            sqrt_m1: constants.sqrt_m1,
            base: ExtPoint {
                x: bx,
                y: by,
                z: FE_ONE,
                t: fe_mul(&bx, &by),
            },
        }
    })
}

#[inline]
fn fe_from_u64(v: u64) -> Fe {
    [v & FE_MASK, v >> 51, 0, 0, 0]
}

#[inline]
fn fe_reduce(mut r: Fe) -> Fe {
    let mut c = r[0] >> 51;
    r[0] &= FE_MASK;
    r[1] += c;
    c = r[1] >> 51;
    r[1] &= FE_MASK;
    r[2] += c;
    c = r[2] >> 51;
    r[2] &= FE_MASK;
    r[3] += c;
    c = r[3] >> 51;
    r[3] &= FE_MASK;
    r[4] += c;
    c = r[4] >> 51;
    r[4] &= FE_MASK;
    r[0] += c * 19;
    c = r[0] >> 51;
    r[0] &= FE_MASK;
    r[1] += c;
    r
}

#[inline]
fn fe_add(a: &Fe, b: &Fe) -> Fe {
    fe_reduce([
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ])
}

#[inline]
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    // Add 4*p so subtraction never underflows for limbs < 2^53.
    let a = fe_reduce(*a);
    let b = fe_reduce(*b);
    fe_reduce([
        a[0] + 4 * (FE_MASK - 18) - b[0],
        a[1] + 4 * FE_MASK - b[1],
        a[2] + 4 * FE_MASK - b[2],
        a[3] + 4 * FE_MASK - b[3],
        a[4] + 4 * FE_MASK - b[4],
    ])
}

#[inline]
fn fe_neg(a: &Fe) -> Fe {
    fe_sub(&FE_ZERO, a)
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let a0 = a[0] as u128;
    let a1 = a[1] as u128;
    let a2 = a[2] as u128;
    let a3 = a[3] as u128;
    let a4 = a[4] as u128;

    let b0 = b[0] as u128;
    let b1 = b[1] as u128;
    let b2 = b[2] as u128;
    let b3 = b[3] as u128;
    let b4 = b[4] as u128;

    let b1_19 = b1 * 19;
    let b2_19 = b2 * 19;
    let b3_19 = b3 * 19;
    let b4_19 = b4 * 19;

    let mut r0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let mut r1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let mut r2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let mut r3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
    let mut r4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

    let mask128 = FE_MASK as u128;
    let mut c = r0 >> 51;
    r0 &= mask128;
    r1 += c;
    c = r1 >> 51;
    r1 &= mask128;
    r2 += c;
    c = r2 >> 51;
    r2 &= mask128;
    r3 += c;
    c = r3 >> 51;
    r3 &= mask128;
    r4 += c;
    c = r4 >> 51;
    r4 &= mask128;
    r0 += c * 19;
    c = r0 >> 51;
    r0 &= mask128;
    r1 += c;

    [r0 as u64, r1 as u64, r2 as u64, r3 as u64, r4 as u64]
}

#[inline]
fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_pow_le(base: &Fe, exp_le: &[u8; 32]) -> Fe {
    let mut acc = FE_ONE;
    for byte in exp_le.iter().rev() {
        for bit in (0..8).rev() {
            acc = fe_sq(&acc);
            let b = (byte >> bit) & 1;
            let prod = fe_mul(&acc, base);
            acc = fe_cselect(&acc, &prod, b);
        }
    }
    acc
}

fn fe_inv(z: &Fe) -> Fe {
    fe_pow_le(z, &P_MINUS_2_BYTES)
}

#[inline]
fn fe_cselect(a: &Fe, b: &Fe, choice: u8) -> Fe {
    let mask = black_box(0u64.wrapping_sub((choice & 1) as u64));
    [
        (a[0] & !mask) | (b[0] & mask),
        (a[1] & !mask) | (b[1] & mask),
        (a[2] & !mask) | (b[2] & mask),
        (a[3] & !mask) | (b[3] & mask),
        (a[4] & !mask) | (b[4] & mask),
    ]
}

fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let mut h = fe_reduce(fe_reduce(*a));
    // Canonical reduction mod p = 2^255 - 19 (ref10 constant-time method).
    let mut q = (h[0] + 19) >> 51;
    q = (h[1] + q) >> 51;
    q = (h[2] + q) >> 51;
    q = (h[3] + q) >> 51;
    q = (h[4] + q) >> 51;

    h[0] += 19 * q;
    let mut c = h[0] >> 51;
    h[0] &= FE_MASK;
    h[1] += c;
    c = h[1] >> 51;
    h[1] &= FE_MASK;
    h[2] += c;
    c = h[2] >> 51;
    h[2] &= FE_MASK;
    h[3] += c;
    c = h[3] >> 51;
    h[3] &= FE_MASK;
    h[4] += c;
    h[4] &= FE_MASK;

    let mut out = [0u8; 32];
    let w0 = h[0] | (h[1] << 51);
    let w1 = (h[1] >> 13) | (h[2] << 38);
    let w2 = (h[2] >> 26) | (h[3] << 25);
    let w3 = (h[3] >> 39) | (h[4] << 12);
    out[0..8].copy_from_slice(&w0.to_le_bytes());
    out[8..16].copy_from_slice(&w1.to_le_bytes());
    out[16..24].copy_from_slice(&w2.to_le_bytes());
    out[24..32].copy_from_slice(&w3.to_le_bytes());
    out
}

fn le32_lt(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut borrow: i16 = 0;
    for i in 0..32 {
        let diff = a[i] as i16 - b[i] as i16 - borrow;
        borrow = ((diff as u16) >> 15) as i16;
    }
    black_box(borrow) == 1
}

fn fe_from_bytes_canonical(bytes: &[u8; 32]) -> Option<Fe> {
    if !le32_lt(bytes, &P_BYTES) {
        return None;
    }
    let w0 = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let w1 = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let w2 = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let w3 = u64::from_le_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);
    Some([
        w0 & FE_MASK,
        ((w0 >> 51) | (w1 << 13)) & FE_MASK,
        ((w1 >> 38) | (w2 << 26)) & FE_MASK,
        ((w2 >> 25) | (w3 << 39)) & FE_MASK,
        (w3 >> 12) & FE_MASK,
    ])
}

fn recover_x_with(y: &Fe, sign: u8, d: &Fe, sqrt_m1: &Fe) -> Option<Fe> {
    let y2 = fe_sq(y);
    let u = fe_sub(&y2, &FE_ONE);
    let v = fe_add(&fe_mul(d, &y2), &FE_ONE);
    let v2 = fe_sq(&v);
    let v3 = fe_mul(&v2, &v);
    let v7 = fe_mul(&fe_sq(&v3), &v);
    let uv7 = fe_mul(&u, &v7);
    let pow = fe_pow_le(&uv7, &P_MINUS_5_DIV_8_BYTES);
    let mut x = fe_mul(&fe_mul(&u, &v3), &pow);

    let vx2 = fe_mul(&v, &fe_sq(&x));
    let vx2_bytes = fe_to_bytes(&vx2);
    let u_bytes = fe_to_bytes(&u);
    let neg_u_bytes = fe_to_bytes(&fe_neg(&u));

    if ct_eq(&vx2_bytes, &u_bytes) {
        // x is valid
    } else if ct_eq(&vx2_bytes, &neg_u_bytes) {
        x = fe_mul(&x, sqrt_m1);
    } else {
        return None;
    }

    let x_bytes = fe_to_bytes(&x);
    if ct_eq(&x_bytes, &[0u8; 32]) && sign == 1 {
        return None;
    }
    if (x_bytes[0] & 1) != (sign & 1) {
        x = fe_neg(&x);
    }
    Some(x)
}

fn point_identity() -> ExtPoint {
    ExtPoint {
        x: FE_ZERO,
        y: FE_ONE,
        z: FE_ONE,
        t: FE_ZERO,
    }
}

fn point_is_identity(p: &ExtPoint) -> bool {
    let enc = point_compress(p);
    let mut expected = [0u8; 32];
    expected[0] = 1;
    ct_eq(&enc, &expected)
}

fn point_add(p: &ExtPoint, q: &ExtPoint) -> ExtPoint {
    let d2 = &curve_constants().d2;
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let c = fe_mul(&fe_mul(&p.t, d2), &q.t);
    let z2 = fe_add(&p.z, &p.z);
    let d = fe_mul(&z2, &q.z);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);
    ExtPoint {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        t: fe_mul(&e, &h),
        z: fe_mul(&f, &g),
    }
}

fn point_mul_8(p: &ExtPoint) -> ExtPoint {
    let p2 = point_add(p, p);
    let p4 = point_add(&p2, &p2);
    point_add(&p4, &p4)
}

fn point_cselect(a: &ExtPoint, b: &ExtPoint, choice: u8) -> ExtPoint {
    ExtPoint {
        x: fe_cselect(&a.x, &b.x, choice),
        y: fe_cselect(&a.y, &b.y, choice),
        z: fe_cselect(&a.z, &b.z, choice),
        t: fe_cselect(&a.t, &b.t, choice),
    }
}

fn scalar_mul(point: &ExtPoint, scalar_le: &[u8; 32]) -> ExtPoint {
    // Constant-time double-and-add (Montgomery-ladder-style branchless select).
    let mut r0 = point_identity();
    let mut r1 = *point;
    for byte in scalar_le.iter().rev() {
        for bit in (0..8).rev() {
            let b = (byte >> bit) & 1;
            let sum = point_add(&r0, &r1);
            let dbl0 = point_add(&r0, &r0);
            let dbl1 = point_add(&r1, &r1);
            r0 = point_cselect(&dbl0, &sum, b);
            r1 = point_cselect(&sum, &dbl1, b);
        }
    }
    r0
}

fn scalar_mul_base(scalar_le: &[u8; 32]) -> ExtPoint {
    scalar_mul(&curve_constants().base, scalar_le)
}

fn point_compress(p: &ExtPoint) -> [u8; 32] {
    let zi = fe_inv(&p.z);
    let x = fe_mul(&p.x, &zi);
    let y = fe_mul(&p.y, &zi);
    let x_bytes = fe_to_bytes(&x);
    let mut out = fe_to_bytes(&y);
    out[31] |= (x_bytes[0] & 1) << 7;
    out
}

fn point_decompress(bytes: &[u8; 32]) -> Option<ExtPoint> {
    let sign = (bytes[31] >> 7) & 1;
    let mut y_bytes = *bytes;
    y_bytes[31] &= 0x7f;
    let y = fe_from_bytes_canonical(&y_bytes)?;
    let cc = curve_constants();
    let x = recover_x_with(&y, sign, &cc.d, &cc.sqrt_m1)?;
    Some(ExtPoint {
        x,
        y,
        z: FE_ONE,
        t: fe_mul(&x, &y),
    })
}

// --- Scalar arithmetic mod L (constant-time) ---

fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    let mut l_bytes = [0u8; 32];
    for (i, limb) in L_LIMBS.iter().enumerate() {
        l_bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    le32_lt(s, &l_bytes)
}

fn scalar_reduce_64(bytes: &[u8; 64]) -> [u8; 32] {
    // Constant-time bitwise long reduction mod L (512 steps).
    let mut rem = [0u64; 4];
    for bit_idx in (0..512).rev() {
        let bit = ((bytes[bit_idx / 8] >> (bit_idx % 8)) & 1) as u64;
        let mut carry = bit;
        for limb in rem.iter_mut() {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        // Compute tmp = rem - L with borrow.
        let mut tmp = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = rem[i].overflowing_sub(L_LIMBS[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            tmp[i] = d2;
            borrow = (b1 as u64) | (b2 as u64);
        }
        // Select tmp if borrow == 0 (rem >= L).
        let take = borrow.wrapping_sub(1); // 0xffff... if borrow == 0, else 0
        for i in 0..4 {
            rem[i] = (rem[i] & !take) | (tmp[i] & take);
        }
    }

    let mut out = [0u8; 32];
    for (i, limb) in rem.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

fn scalar_mul_add(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let mut al = [0u64; 4];
    let mut bl = [0u64; 4];
    let mut cl = [0u64; 4];
    for i in 0..4 {
        let off = i * 8;
        al[i] = u64::from_le_bytes([
            a[off],
            a[off + 1],
            a[off + 2],
            a[off + 3],
            a[off + 4],
            a[off + 5],
            a[off + 6],
            a[off + 7],
        ]);
        bl[i] = u64::from_le_bytes([
            b[off],
            b[off + 1],
            b[off + 2],
            b[off + 3],
            b[off + 4],
            b[off + 5],
            b[off + 6],
            b[off + 7],
        ]);
        cl[i] = u64::from_le_bytes([
            c[off],
            c[off + 1],
            c[off + 2],
            c[off + 3],
            c[off + 4],
            c[off + 5],
            c[off + 6],
            c[off + 7],
        ]);
    }

    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let cur = prod[i + j] as u128 + (al[i] as u128) * (bl[j] as u128) + carry;
            prod[i + j] = cur as u64;
            carry = cur >> 64;
        }
        prod[i + 4] = carry as u64;
    }

    let mut carry = 0u128;
    for i in 0..4 {
        let cur = prod[i] as u128 + cl[i] as u128 + carry;
        prod[i] = cur as u64;
        carry = cur >> 64;
    }
    for word in prod.iter_mut().skip(4) {
        let cur = *word as u128 + carry;
        *word = cur as u64;
        carry = cur >> 64;
    }

    let mut wide = [0u8; 64];
    for (i, limb) in prod.iter().enumerate() {
        wide[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    let reduced = scalar_reduce_64(&wide);
    zeroize_u64_slice(&mut al);
    zeroize_u64_slice(&mut bl);
    zeroize_u64_slice(&mut cl);
    zeroize_u64_slice(&mut prod);
    zeroize_slice(&mut wide);
    reduced
}

// ============================================================================
// RFC test vectors & unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // 1,000,000 'a' bytes (streaming verification).
        let mut h = Sha256::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&chunk);
        }
        assert_eq!(
            hex_encode(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn hmac_sha256_rfc_4231_vectors() {
        // Test Case 1
        let key1 = [0x0bu8; 20];
        assert_eq!(
            hex_encode(&hmac_sha256(&key1, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test Case 2 (Jefe)
        assert_eq!(
            hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test Case 6 (key > 64 bytes)
        let key6 = [0xaau8; 131];
        assert_eq!(
            hex_encode(&hmac_sha256(
                &key6,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // Test Case 7 (key > 64 bytes & long data)
        let data7 = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        assert_eq!(
            hex_encode(&hmac_sha256(&key6, data7)),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }

    #[test]
    fn hkdf_sha256_rfc_5869_vectors() {
        // Test Case 1
        let ikm = [0x0bu8; 22];
        let salt = hex_decode("000102030405060708090a0b0c").unwrap();
        let info = hex_decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let mut okm = [0u8; 42];
        hkdf_sha256(&salt, &ikm, &info, &mut okm);
        assert_eq!(
            hex_encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );

        // Test Case 3 (empty salt & empty info)
        let mut okm3 = [0u8; 42];
        hkdf_sha256(&[], &ikm, &[], &mut okm3);
        assert_eq!(
            hex_encode(&okm3),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }

    #[test]
    fn poly1305_rfc_8439_section_2_5_2() {
        let key: [u8; 32] =
            hex_decode("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
                .unwrap()
                .try_into()
                .unwrap();
        let mut mac = Poly1305::new(&key);
        mac.update(b"Cryptographic Forum Research Group");
        assert_eq!(
            hex_encode(&mac.finalize()),
            "a8061dc1305136c6c22b8baf0c0127a9"
        );
    }

    #[test]
    fn chacha20_poly1305_rfc_8439_section_2_8_2() {
        let key: [u8; 32] =
            hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .unwrap()
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex_decode("070000004041424344454647")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex_decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let expected_ct = concat!(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36",
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc",
            "3ff4def08e4b7a9de576d26586cec64b6116",
            "1ae10b594f09e26a7e902ecbd0600691",
        );

        let sealed = chacha20_poly1305_encrypt(&key, &nonce, &aad, plaintext);
        assert_eq!(hex_encode(&sealed), expected_ct);

        let opened = chacha20_poly1305_decrypt(&key, &nonce, &aad, &sealed).unwrap();
        assert_eq!(opened.as_slice(), plaintext.as_slice());

        // Reject tampered ciphertext, tag, AAD, nonce, and truncated buffer.
        let mut bad_ct = sealed.clone();
        bad_ct[0] ^= 0x01;
        assert!(chacha20_poly1305_decrypt(&key, &nonce, &aad, &bad_ct).is_err());

        let mut bad_tag = sealed.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x80;
        assert!(chacha20_poly1305_decrypt(&key, &nonce, &aad, &bad_tag).is_err());

        assert!(chacha20_poly1305_decrypt(&key, &nonce, b"wrong-aad", &sealed).is_err());
        let bad_nonce = [0u8; 12];
        assert!(chacha20_poly1305_decrypt(&key, &bad_nonce, &aad, &sealed).is_err());
        assert!(chacha20_poly1305_decrypt(&key, &nonce, &aad, &sealed[..15]).is_err());
    }

    #[test]
    fn ed25519_curve_and_order_invariants() {
        let cc = curve_constants();
        // Verify base point B lies on -x^2 + y^2 = 1 + d*x^2*y^2.
        let x2 = fe_sq(&cc.base.x);
        let y2 = fe_sq(&cc.base.y);
        let lhs = fe_sub(&y2, &x2);
        let rhs = fe_add(&FE_ONE, &fe_mul(&cc.d, &fe_mul(&x2, &y2)));
        assert_eq!(fe_to_bytes(&lhs), fe_to_bytes(&rhs));

        // Verify d * 121666 == -121665 mod p.
        let d_check = fe_mul(&cc.d, &fe_from_u64(121_666));
        assert_eq!(
            fe_to_bytes(&d_check),
            fe_to_bytes(&fe_neg(&fe_from_u64(121_665)))
        );

        // Verify [L]B == identity.
        let mut l_bytes = [0u8; 32];
        for (i, limb) in L_LIMBS.iter().enumerate() {
            l_bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        assert!(point_is_identity(&scalar_mul_base(&l_bytes)));
    }

    #[test]
    fn ed25519_rfc_8032_vectors_1_2_3_and_rejection() {
        // Vector 1 (empty message)
        let seed1: [u8; 32] =
            hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap();
        let pk1_expected = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let sig1_expected = concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        let kp1 = ed25519_keypair_from_seed(&seed1);
        assert_eq!(kp1.public_hex(), pk1_expected);
        let sig1 = kp1.sign(b"");
        assert_eq!(hex_encode(&sig1), sig1_expected);
        assert!(ed25519_verify(&kp1.public_key, b"", &sig1));

        // Vector 2 (1-byte message 0x72)
        let seed2: [u8; 32] =
            hex_decode("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
                .unwrap()
                .try_into()
                .unwrap();
        let pk2_expected = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
        let sig2_expected = concat!(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );
        let kp2 = ed25519_keypair_from_seed(&seed2);
        assert_eq!(kp2.public_hex(), pk2_expected);
        let sig2 = kp2.sign(&[0x72]);
        assert_eq!(hex_encode(&sig2), sig2_expected);
        assert!(ed25519_verify(&kp2.public_key, &[0x72], &sig2));

        // Vector 3 (2-byte message 0xaf82)
        let seed3: [u8; 32] =
            hex_decode("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
                .unwrap()
                .try_into()
                .unwrap();
        let pk3_expected = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
        let sig3_expected = concat!(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac",
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        );
        let kp3 = ed25519_keypair_from_seed(&seed3);
        assert_eq!(kp3.public_hex(), pk3_expected);
        let sig3 = kp3.sign(&[0xaf, 0x82]);
        assert_eq!(hex_encode(&sig3), sig3_expected);
        assert!(ed25519_verify(&kp3.public_key, &[0xaf, 0x82], &sig3));

        // Reject mutated signature, message, and public key.
        let mut bad_sig = sig1;
        bad_sig[0] ^= 0x01;
        assert!(!ed25519_verify(&kp1.public_key, b"", &bad_sig));
        bad_sig = sig1;
        bad_sig[63] ^= 0x01;
        assert!(!ed25519_verify(&kp1.public_key, b"", &bad_sig));
        assert!(!ed25519_verify(&kp1.public_key, b"x", &sig1));
        assert!(!ed25519_verify(&kp2.public_key, b"", &sig1));

        // Reject non-canonical S = L.
        let mut non_canon_sig = sig1;
        let mut l_bytes = [0u8; 32];
        for (i, limb) in L_LIMBS.iter().enumerate() {
            l_bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        non_canon_sig[32..].copy_from_slice(&l_bytes);
        assert!(!ed25519_verify(&kp1.public_key, b"", &non_canon_sig));

        // Reject identity public key.
        let mut id_pk = [0u8; 32];
        id_pk[0] = 1;
        let mut id_sig = [0u8; 64];
        id_sig[0] = 1;
        assert!(!ed25519_verify(&id_pk, b"", &id_sig));

        // Fresh keypair generation & roundtrip.
        let gen = ed25519_generate_keypair().unwrap();
        let msg = b"anvarea-license-attestation";
        let sig = gen.sign(msg);
        assert!(ed25519_verify(&gen.public_key, msg, &sig));
    }

    #[test]
    fn hex_ct_eq_and_secret_bytes_safety() {
        assert_eq!(hex_encode(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(hex_decode("00AbFF").unwrap(), vec![0x00, 0xab, 0xff]);
        assert!(hex_decode("0").is_err());
        assert!(hex_decode("zz").is_err());
        assert!(hex_decode("00 11").is_err());
        assert!(hex_decode("éé").is_err());

        assert!(ct_eq(b"hello", b"hello"));
        assert!(!ct_eq(b"hello", b"hellp"));
        assert!(!ct_eq(b"hello", b"hell"));
        assert!(ct_eq_hashed(b"variable-secret-1", b"variable-secret-1"));
        assert!(!ct_eq_hashed(b"variable-secret-1", b"short"));

        let secret = SecretBytes::new(vec![1, 2, 3, 4]);
        assert_eq!(secret.as_bytes(), &[1, 2, 3, 4]);
        assert_eq!(secret.len(), 4);
        assert!(!secret.is_empty());
        assert_eq!(format!("{secret:?}"), "SecretBytes(<redacted len=4>)");

        let r_sec = random_secret(32).unwrap();
        assert_eq!(r_sec.len(), 32);

        let r = random_hex(16).unwrap();
        assert_eq!(r.len(), 32);
        assert_eq!(hex_decode(&r).unwrap().len(), 16);
    }

    #[test]
    fn sha512_hmac_hkdf_and_chacha_extra_vectors() {
        // FIPS 180-4 SHA-512 vectors (empty, "abc", 112-byte multi-block boundary)
        assert_eq!(
            hex_encode(&sha512(&[b""])),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hex_encode(&sha512(&[b"abc"])),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        let msg112 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(
            hex_encode(&sha512(&[msg112])),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );

        // RFC 4231 HMAC-SHA256 TC 3, 4, 5
        assert_eq!(
            hex_encode(&hmac_sha256(&[0xaau8; 20], &[0xddu8; 50])),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        let key4 = hex_decode("0102030405060708090a0b0c0d0e0f10111213141516171819").unwrap();
        assert_eq!(
            hex_encode(&hmac_sha256(&key4, &[0xcdu8; 50])),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );
        assert_eq!(
            hex_encode(&hmac_sha256(&[0x0cu8; 20], b"Test With Truncation")),
            "a3b6167473100ee06e0c796c2955552bfa6f7c0a6a8aef8b93f860aab0cd20c5"
        );

        // RFC 5869 HKDF-SHA256 TC 2 (80-byte inputs, 82-byte output) + error limit
        let ikm2: Vec<u8> = (0x00u8..0x50).collect();
        let salt2: Vec<u8> = (0x60u8..0xb0).collect();
        let info2: Vec<u8> = (0xb0u8..=0xff).collect();
        let mut okm2 = [0u8; 82];
        try_hkdf_sha256(&salt2, &ikm2, &info2, &mut okm2).unwrap();
        assert_eq!(
            hex_encode(&okm2),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
        );
        let mut too_big = vec![0u8; 255 * 32 + 1];
        assert!(try_hkdf_sha256(&[], &ikm2, &[], &mut too_big).is_err());

        // RFC 8439 §2.3.2 ChaCha20 block test vector (counter = 1)
        let key: [u8; 32] = (0x00u8..0x20).collect::<Vec<_>>().try_into().unwrap();
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let blk = chacha20_block(&key, 1, &nonce);
        assert_eq!(hex_encode(&blk[..16]), "10f1e7e4d13b5915500fdd1fa32071c4");
        // Empty plaintext AEAD roundtrip via fallible & SecretBytes helpers
        let sealed = try_chacha20_poly1305_encrypt(&key, &nonce, b"aad", b"").unwrap();
        assert_eq!(sealed.len(), 16);
        let opened = chacha20_poly1305_decrypt_secret(&key, &nonce, b"aad", &sealed).unwrap();
        assert!(opened.is_empty());
    }

    #[test]
    fn ed25519_rejects_torsion_non_canonical_and_malleability() {
        let kp = ed25519_keypair_from_seed(&[0x11u8; 32]);
        let msg = b"strict-ed25519-edge-cases";
        let sig = kp.sign(msg);
        assert!(ed25519_verify(&kp.public_key, msg, &sig));
        assert_eq!(kp.seed_secret().as_bytes(), &[0x11u8; 32]);

        // Reject all non-canonical y >= p and negative zero (-0) for both A and R.
        let mut neg_zero = [0u8; 32];
        neg_zero[0] = 1;
        neg_zero[31] = 0x80;
        let mut p_plus_1 = P_BYTES;
        p_plus_1[0] = p_plus_1[0].wrapping_add(1);
        for bad_pt in [P_BYTES, p_plus_1, neg_zero] {
            assert!(!ed25519_verify(&bad_pt, msg, &sig));
            let mut bad_r_sig = sig;
            bad_r_sig[..32].copy_from_slice(&bad_pt);
            assert!(!ed25519_verify(&kp.public_key, msg, &bad_r_sig));
        }

        // Reject S = L + 1 and S = max.
        let mut l_bytes = [0u8; 32];
        for (i, limb) in L_LIMBS.iter().enumerate() {
            l_bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        let mut l_plus_1 = l_bytes;
        l_plus_1[0] = l_plus_1[0].wrapping_add(1);
        for bad_s in [l_bytes, l_plus_1, [0xffu8; 32]] {
            let mut bad_sig = sig;
            bad_sig[32..].copy_from_slice(&bad_s);
            assert!(!ed25519_verify(&kp.public_key, msg, &bad_sig));
        }

        // Reject small-order torsion points (orders 1, 2, 4, 8) for both A and R.
        let mut ord2 = [0u8; 32];
        ord2.copy_from_slice(&fe_to_bytes(&fe_neg(&FE_ONE)));
        let ord4_a = point_compress(&ExtPoint {
            x: curve_constants().sqrt_m1,
            y: FE_ZERO,
            z: FE_ONE,
            t: FE_ZERO,
        });
        let ord4_b = point_compress(&ExtPoint {
            x: fe_neg(&curve_constants().sqrt_m1),
            y: FE_ZERO,
            z: FE_ONE,
            t: FE_ZERO,
        });
        for torsion in [point_compress(&point_identity()), ord2, ord4_a, ord4_b] {
            let mut bad_r_sig = sig;
            bad_r_sig[..32].copy_from_slice(&torsion);
            assert!(!ed25519_verify(&kp.public_key, msg, &bad_r_sig));
            assert!(!ed25519_verify(&torsion, msg, &sig));
        }

        // Verify and reject all 8 Ed25519 small-order torsion points (orders 1, 2, 4, 8).
        let small_order_hex = [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        ];
        for hex in small_order_hex {
            let pt: [u8; 32] = hex_decode(hex).unwrap().try_into().unwrap();
            let decomp = point_decompress(&pt).unwrap();
            assert!(point_is_identity(&point_mul_8(&decomp)));
            assert!(!ed25519_verify(&pt, msg, &sig));
            let mut bad_r_sig = sig;
            bad_r_sig[..32].copy_from_slice(&pt);
            assert!(!ed25519_verify(&kp.public_key, msg, &bad_r_sig));
        }
    }
}
