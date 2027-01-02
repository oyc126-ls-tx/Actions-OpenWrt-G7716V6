// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS Zero-Trust Encrypted Cross-Board Config Migration Vault (`.ferro` Snapshot).
//!
//! Enables safe, hardware-agnostic configuration migration across heterogeneous FerroOS boards
//! (e.g. G100S-17N3 -> F7015TV3 / G7715V5 / Tianyi TYFZA1 / BPI-R4 / x86_64) without carrying
//! board-specific MACs, MTD/caldata, PCIe `path`/`phy*` bindings, `mt7996e` params, or port names.
//!
//! Architecture & security invariants (100% zero external crates):
//! - **Export (`POST /api/system/vault/export`)**: Extracts ONLY portable logical settings
//!   (PPPoE/WAN credentials, Wi-Fi SSID/password/country, IPsec gateway config including `encap=1`,
//!   DNS policy + optimistic cache, DHCP static leases, firewall port forwards, proxy direct CIDRs,
//!   and panel LED preference); strictly strips all hardware-bound identifiers.
//! - **Authenticated Encryption (`FERROVAULT1`)**:
//!   - KDF: RFC 8018 PBKDF2-HMAC-SHA256 (100,000 iterations default, random 16-byte salt)
//!   - Subkeys: domain-separated HMAC-SHA256 key derivation (`enc_key`, `mac_key`) bound to 12-byte nonce
//!   - Cipher: RFC 8439 ChaCha20 (counter = 1, constant-time ARX)
//!   - Integrity: Encrypt-then-MAC HMAC-SHA256 over `header[0..50] || ciphertext` (32-byte tag),
//!     verified in constant time (`crate::crypto::ct_eq`) BEFORE decryption.
//!   - Wrong passphrase or any 1-bit flip cleanly returns HTTP `400 VAULT_AUTH_FAILED`.
//!   - All derived key material & intermediate buffers are volatile-zeroized after use.
//! - **Safe Preview & Cross-Board Import (`POST /api/system/vault/preview` & `/import`)**:
//!   - Strictly validates schema (`ferro.vault.v1`) and every field against shell/UCI injection.
//!   - Maps logical settings onto the target board's actual [`BoardCapabilities`] (skips Wi-Fi on
//!     wired-only `F7015TV3`/`PT1500`/`x86_64`, skips panel LED on unsupported boards, preserves
//!     target board's real WAN/LAN interface names and hardware `macaddr`/`path`/`phy`!).
//!   - Commits atomically through FerroOS's existing [`crate::infra::tx`] transaction + rollback engine.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::ptr::write_volatile;
use std::sync::Mutex;

use ferro_common::json::{parse as parse_json_strict, JsonValue};
use ferro_common::sha256::{sha256_hex, Sha256};
use ferro_common::tx::execute_reload_hooks_list;
use ferro_common::uci::UciPackage;
use ferro_ipsec::config::IpsecGwConfig;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};

use crate::crypto::{ct_eq, random_bytes_32};
use crate::domains_net::write_board_header;
use crate::http::{HttpRequest, HttpResponse};
use crate::infra::sys::is_live_openwrt_sysroot;
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, ReloadHook, TxBundle, TxCommitResult, TxError,
    TxFileChange, DEFAULT_MIN_CONFIRM_MS,
};
use crate::infra::tx_schema::{
    validate_dhcp_uci, validate_firewall_uci, validate_ipsec_uci, validate_network_uci,
    validate_proxy_bundle, validate_wireless_uci,
};
use crate::infra::uci::{UciDoc, UciDocSection};
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

// ---------------------------------------------------------------------------
// Wire format & cryptographic constants
// ---------------------------------------------------------------------------

/// Exact 11-byte binary magic prefix of `.ferro` encrypted vault files.
pub const VAULT_MAGIC: &[u8; 11] = b"FERROVAULT1";
/// Supported binary container format version.
pub const VAULT_FORMAT_VERSION: u8 = 1;
/// Cipher suite ID: PBKDF2-HMAC-SHA256 + ChaCha20 (RFC 8439) + EtM-HMAC-SHA256.
pub const VAULT_SUITE_CHACHA20_HMAC_SHA256: u8 = 1;
/// Reserved header flags (currently 0; any unknown bit is rejected).
pub const VAULT_FLAGS_NONE: u8 = 0;
/// Fixed authenticated header length: 11 + 1 + 1 + 1 + 4 + 16 + 12 + 4 = 50 bytes.
pub const VAULT_HEADER_LEN: usize = 50;
/// Trailing HMAC-SHA256 authentication tag length.
pub const VAULT_TAG_LEN: usize = 32;
/// Logical JSON bundle schema identifier.
pub const VAULT_SCHEMA_ID: &str = "ferro.vault.v1";
/// Logical JSON bundle schema version.
pub const VAULT_SCHEMA_VERSION: u64 = 1;

/// Default PBKDF2-HMAC-SHA256 iteration count (OWASP-aligned; fast with precomputed HMAC state).
pub const DEFAULT_KDF_ITERATIONS: u32 = 100_000;
/// Minimum accepted PBKDF2 iteration count (prevents weak-KDF downgrade attacks).
pub const MIN_KDF_ITERATIONS: u32 = 10_000;
/// Maximum accepted PBKDF2 iteration count (prevents CPU DoS on embedded routers).
pub const MAX_KDF_ITERATIONS: u32 = 1_000_000;
/// Maximum uncompressed plaintext vault JSON payload size (2 MiB).
pub const MAX_VAULT_PLAINTEXT_BYTES: usize = 2 * 1024 * 1024;
/// Minimum passphrase length enforced on vault export.
pub const MIN_EXPORT_PASSPHRASE_BYTES: usize = 8;
/// Maximum passphrase length accepted on export/decrypt.
pub const MAX_PASSPHRASE_BYTES: usize = 256;

const PROXY_APPS: [&str; 3] = ["mihomo", "sing-box", "xray-core"];
const MAX_WAN_ENTRIES: usize = 16;
const MAX_WIFI_SSIDS: usize = 16;
const MAX_DNS_SERVERS: usize = 64;
const MAX_DNS_HOSTS: usize = 512;
const MAX_DHCP_LEASES: usize = 512;
const MAX_PORT_FORWARDS: usize = 256;
const MAX_PROXY_DIRECT_CIDRS: usize = 4096;

/// Hardware-bound JSON keys strictly forbidden anywhere inside an untrusted vault payload.
const FORBIDDEN_HW_KEYS: &[&str] = &[
    "macaddr",
    "bssid",
    "phy",
    "path",
    "ifname",
    "mtd",
    "caldata",
    "eeprom",
    "board_name",
    "board_id",
    "board_vid",
    "compatible",
    "mt7996e",
    "wan_iface",
    "wan_dev",
    "sfp_combo",
];

/// Serialize concurrent vault import operations in-process.
static VAULT_IMPORT_LOCK: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// Structured errors (zero secret leakage)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl VaultError {
    pub fn invalid_format(msg: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "VAULT_INVALID_FORMAT",
            message: msg.into(),
        }
    }

    pub fn unsupported_version(msg: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "VAULT_UNSUPPORTED_VERSION",
            message: msg.into(),
        }
    }

    pub fn auth_failed() -> Self {
        Self {
            status: 400,
            code: "VAULT_AUTH_FAILED",
            message: "vault authentication failed: wrong passphrase or tampered ciphertext"
                .to_string(),
        }
    }

    pub fn validation(msg: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "VALIDATION_ERROR",
            message: msg.into(),
        }
    }

    pub fn conflict(code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            status: 409,
            code,
            message: msg.into(),
        }
    }

    pub fn forbidden(code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            status: 403,
            code,
            message: msg.into(),
        }
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: 500,
            code: "INTERNAL_ERROR",
            message: msg.into(),
        }
    }

    pub fn to_http_response(&self, request_id: &str) -> HttpResponse {
        HttpResponse::error_json(self.status, self.code, &self.message, request_id)
    }
}

impl From<TxError> for VaultError {
    fn from(e: TxError) -> Self {
        Self {
            status: e.status,
            code: e.code,
            message: e.message,
        }
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust zero-dependency authenticated encryption primitives
// ---------------------------------------------------------------------------

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a byte owned by `buf`.
        unsafe { write_volatile(b, 0) };
    }
}

/// Precomputed RFC 2104 HMAC-SHA256 state backed by `ferro_common::sha256::Sha256`.
/// Eliminates all heap allocations per iteration inside PBKDF2-HMAC-SHA256.
#[derive(Clone)]
struct HmacSha256State {
    inner_base: Sha256,
    outer_base: Sha256,
}

impl HmacSha256State {
    fn new(key: &[u8]) -> Self {
        let mut k_block = [0u8; 64];
        if key.len() > 64 {
            let mut h = Sha256::new();
            h.update(key);
            let digest = h.finalize();
            k_block[..32].copy_from_slice(&digest);
        } else {
            k_block[..key.len()].copy_from_slice(key);
        }

        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= k_block[i];
            opad[i] ^= k_block[i];
        }

        let mut inner_base = Sha256::new();
        inner_base.update(&ipad);
        let mut outer_base = Sha256::new();
        outer_base.update(&opad);

        zeroize_bytes(&mut k_block);
        zeroize_bytes(&mut ipad);
        zeroize_bytes(&mut opad);

        Self {
            inner_base,
            outer_base,
        }
    }

    fn mac_parts(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut inner = self.inner_base.clone();
        for part in parts {
            inner.update(part);
        }
        let mut inner_digest = inner.finalize();

        let mut outer = self.outer_base.clone();
        outer.update(&inner_digest);
        zeroize_bytes(&mut inner_digest);
        outer.finalize()
    }
}

/// RFC 8018 PBKDF2-HMAC-SHA256 key derivation filling `out` (zero heap allocations).
pub fn pbkdf2_hmac_sha256(passphrase: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    if out.is_empty() || iterations == 0 {
        return;
    }
    let hmac = HmacSha256State::new(passphrase);
    let mut block_idx: u32 = 1;
    for chunk in out.chunks_mut(32) {
        let mut u = hmac.mac_parts(&[salt, &block_idx.to_be_bytes()]);
        let mut acc = u;
        for _ in 1..iterations {
            u = hmac.mac_parts(&[&u]);
            for i in 0..32 {
                acc[i] ^= u[i];
            }
        }
        chunk.copy_from_slice(&acc[..chunk.len()]);
        zeroize_bytes(&mut u);
        zeroize_bytes(&mut acc);
        block_idx = block_idx.wrapping_add(1);
    }
}

#[inline(always)]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865; // "expa"
    init[1] = 0x3320_646e; // "nd 3"
    init[2] = 0x7962_2d32; // "2-by"
    init[3] = 0x6b20_6574; // "te k"
    for i in 0..8 {
        init[4 + i] = u32::from_le_bytes([
            key[i * 4],
            key[i * 4 + 1],
            key[i * 4 + 2],
            key[i * 4 + 3],
        ]);
    }
    init[12] = counter;
    for i in 0..3 {
        init[13 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }

    let mut state = init;
    for _ in 0..10 {
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);
        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = state[i].wrapping_add(init[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// RFC 8439 ChaCha20 XOR stream cipher (constant-time ARX, zero lookup tables).
pub fn chacha20_xor(
    key: &[u8; 32],
    nonce: &[u8; 12],
    initial_counter: u32,
    data: &mut [u8],
) -> Result<(), VaultError> {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let mut ks = chacha20_block(key, counter, nonce);
        for (dst, &k) in chunk.iter_mut().zip(ks.iter()) {
            *dst ^= k;
        }
        zeroize_bytes(&mut ks);
        counter = counter
            .checked_add(1)
            .ok_or_else(|| VaultError::internal("ChaCha20 block counter overflow"))?;
    }
    Ok(())
}

fn derive_vault_subkeys(
    passphrase: &[u8],
    salt: &[u8; 16],
    nonce: &[u8; 12],
    iterations: u32,
) -> ([u8; 32], [u8; 32]) {
    let mut master = [0u8; 32];
    pbkdf2_hmac_sha256(passphrase, salt, iterations, &mut master);
    let kdf = HmacSha256State::new(&master);
    let enc_key = kdf.mac_parts(&[b"ferro-vault-v1-enc\x01", nonce]);
    let mac_key = kdf.mac_parts(&[b"ferro-vault-v1-mac\x01", nonce]);
    zeroize_bytes(&mut master);
    (enc_key, mac_key)
}

/// Parsed metadata from an authenticated `.ferro` container header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHeaderInfo {
    pub format_version: u8,
    pub suite_id: u8,
    pub iterations: u32,
    pub ciphertext_len: usize,
}

/// Encrypt a serialized JSON payload into an authenticated `FERROVAULT1` binary container.
pub fn encrypt_vault_bytes(
    plaintext: &[u8],
    passphrase: &str,
    iterations: u32,
) -> Result<Vec<u8>, VaultError> {
    validate_export_passphrase(passphrase)?;
    if plaintext.is_empty() {
        return Err(VaultError::validation("vault payload must not be empty"));
    }
    if plaintext.len() > MAX_VAULT_PLAINTEXT_BYTES {
        return Err(VaultError::validation(
            "vault payload exceeds 2 MiB maximum size",
        ));
    }
    if !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&iterations) {
        return Err(VaultError::validation(
            "invalid vault KDF iteration count",
        ));
    }

    let r1 = random_bytes_32();
    let r2 = random_bytes_32();
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    salt.copy_from_slice(&r1[..16]);
    nonce.copy_from_slice(&r2[..12]);

    encrypt_vault_bytes_with_params(plaintext, passphrase, iterations, salt, nonce)
}

fn encrypt_vault_bytes_with_params(
    plaintext: &[u8],
    passphrase: &str,
    iterations: u32,
    salt: [u8; 16],
    nonce: [u8; 12],
) -> Result<Vec<u8>, VaultError> {
    let ct_len_u32 = u32::try_from(plaintext.len())
        .map_err(|_| VaultError::validation("vault payload too large"))?;

    let mut header = [0u8; VAULT_HEADER_LEN];
    header[0..11].copy_from_slice(VAULT_MAGIC);
    header[11] = VAULT_FORMAT_VERSION;
    header[12] = VAULT_SUITE_CHACHA20_HMAC_SHA256;
    header[13] = VAULT_FLAGS_NONE;
    header[14..18].copy_from_slice(&iterations.to_be_bytes());
    header[18..34].copy_from_slice(&salt);
    header[34..46].copy_from_slice(&nonce);
    header[46..50].copy_from_slice(&ct_len_u32.to_be_bytes());

    let (mut enc_key, mut mac_key) =
        derive_vault_subkeys(passphrase.as_bytes(), &salt, &nonce, iterations);

    let mut ciphertext = plaintext.to_vec();
    let enc_res = chacha20_xor(&enc_key, &nonce, 1, &mut ciphertext);
    zeroize_bytes(&mut enc_key);
    enc_res?;

    let tag = HmacSha256State::new(&mac_key).mac_parts(&[&header, &ciphertext]);
    zeroize_bytes(&mut mac_key);

    let mut out = Vec::with_capacity(VAULT_HEADER_LEN + ciphertext.len() + VAULT_TAG_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Authenticate and decrypt a `FERROVAULT1` binary container.
///
/// Enforces strict magic/version checks and constant-time Encrypt-then-MAC verification BEFORE
/// decrypting any byte. Wrong passphrase or any tampered bit returns `400 VAULT_AUTH_FAILED`.
pub fn decrypt_vault_bytes(
    blob: &[u8],
    passphrase: &str,
) -> Result<(Vec<u8>, VaultHeaderInfo), VaultError> {
    if passphrase.is_empty()
        || passphrase.len() > MAX_PASSPHRASE_BYTES
        || passphrase.as_bytes().contains(&0)
    {
        return Err(VaultError::auth_failed());
    }
    if blob.len() < VAULT_MAGIC.len() + 1 {
        return Err(VaultError::invalid_format(
            "invalid .ferro vault: file too short or missing FERROVAULT1 header",
        ));
    }
    if &blob[0..11] != VAULT_MAGIC {
        return Err(VaultError::invalid_format(
            "invalid .ferro vault: missing FERROVAULT1 magic header",
        ));
    }
    let version = blob[11];
    if version != VAULT_FORMAT_VERSION {
        return Err(VaultError::unsupported_version(format!(
            "unsupported .ferro vault version {version} (expected {VAULT_FORMAT_VERSION})"
        )));
    }
    if blob.len() < VAULT_HEADER_LEN + VAULT_TAG_LEN + 1 {
        return Err(VaultError::auth_failed());
    }

    let suite_id = blob[12];
    let flags = blob[13];
    if suite_id != VAULT_SUITE_CHACHA20_HMAC_SHA256 || flags != VAULT_FLAGS_NONE {
        return Err(VaultError::auth_failed());
    }
    let iterations = u32::from_be_bytes([blob[14], blob[15], blob[16], blob[17]]);
    if !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&iterations) {
        return Err(VaultError::auth_failed());
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    salt.copy_from_slice(&blob[18..34]);
    nonce.copy_from_slice(&blob[34..46]);
    let ct_len = u32::from_be_bytes([blob[46], blob[47], blob[48], blob[49]]) as usize;
    if ct_len == 0
        || ct_len > MAX_VAULT_PLAINTEXT_BYTES
        || VAULT_HEADER_LEN
            .checked_add(ct_len)
            .and_then(|v| v.checked_add(VAULT_TAG_LEN))
            != Some(blob.len())
    {
        return Err(VaultError::auth_failed());
    }

    let header = &blob[0..VAULT_HEADER_LEN];
    let ciphertext = &blob[VAULT_HEADER_LEN..VAULT_HEADER_LEN + ct_len];
    let stored_tag = &blob[VAULT_HEADER_LEN + ct_len..];

    let (mut enc_key, mut mac_key) =
        derive_vault_subkeys(passphrase.as_bytes(), &salt, &nonce, iterations);
    let computed_tag = HmacSha256State::new(&mac_key).mac_parts(&[header, ciphertext]);
    zeroize_bytes(&mut mac_key);

    if !ct_eq(&computed_tag, stored_tag) {
        zeroize_bytes(&mut enc_key);
        return Err(VaultError::auth_failed());
    }

    let mut plaintext = ciphertext.to_vec();
    let dec_res = chacha20_xor(&enc_key, &nonce, 1, &mut plaintext);
    zeroize_bytes(&mut enc_key);
    dec_res?;

    Ok((
        plaintext,
        VaultHeaderInfo {
            format_version: version,
            suite_id,
            iterations,
            ciphertext_len: ct_len,
        },
    ))
}

fn validate_export_passphrase(passphrase: &str) -> Result<(), VaultError> {
    if passphrase.len() < MIN_EXPORT_PASSPHRASE_BYTES {
        return Err(VaultError::validation(format!(
            "passphrase must be at least {MIN_EXPORT_PASSPHRASE_BYTES} characters"
        )));
    }
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(VaultError::validation(format!(
            "passphrase must not exceed {MAX_PASSPHRASE_BYTES} bytes"
        )));
    }
    if passphrase.as_bytes().contains(&0) {
        return Err(VaultError::validation(
            "passphrase contains forbidden NUL byte",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// RFC 4648 Base64 codec (zero dependencies)
// ---------------------------------------------------------------------------

pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    match bytes.len() - i {
        1 => {
            let n = (bytes[i] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, VaultError> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return Err(VaultError::invalid_format("invalid base64 vault encoding"));
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (idx, chunk) in clean.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == clean.len() / 4;
        let a = val(chunk[0])
            .ok_or_else(|| VaultError::invalid_format("invalid base64 character"))?;
        let b = val(chunk[1])
            .ok_or_else(|| VaultError::invalid_format("invalid base64 character"))?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') => {
                if !is_last || (b & 0x0f) != 0 {
                    return Err(VaultError::invalid_format("invalid base64 padding"));
                }
                out.push((a << 2) | (b >> 4));
            }
            (c_raw, b'=') => {
                let c = val(c_raw)
                    .ok_or_else(|| VaultError::invalid_format("invalid base64 character"))?;
                if !is_last || (c & 0x03) != 0 {
                    return Err(VaultError::invalid_format("invalid base64 padding"));
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (c_raw, d_raw) => {
                let c = val(c_raw)
                    .ok_or_else(|| VaultError::invalid_format("invalid base64 character"))?;
                let d = val(d_raw)
                    .ok_or_else(|| VaultError::invalid_format("invalid base64 character"))?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Portable Logical Config Bundle (`ferro.vault.v1`) data model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableWanConfig {
    pub logical_id: String,
    pub proto: String,
    pub username: String,
    pub password: String,
    pub service: String,
    pub ac: String,
    pub ipv6: Option<String>,
    pub peerdns: Option<bool>,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    pub metric: Option<u16>,
    pub keepalive: Option<String>,
    pub ipaddr: Option<String>,
    pub netmask: Option<String>,
    pub gateway: Option<String>,
    pub reqaddress: Option<String>,
    pub reqprefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableWifiSsid {
    pub band: String,
    pub ssid: String,
    pub encryption: String,
    pub key: String,
    pub hidden: bool,
    pub isolate: bool,
    pub disabled: bool,
    pub ieee80211r: bool,
    pub ieee80211k: bool,
    pub mlo: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableWifiConfig {
    pub country: String,
    pub ssids: Vec<PortableWifiSsid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableIpsecGwConfig {
    pub enabled: bool,
    pub server_v4: Option<String>,
    pub server_v6: Option<String>,
    pub local_id: String,
    pub remote_id: String,
    pub auth_mode: String,
    pub psk: String,
    pub tunnel_v4: String,
    pub tunnel_v6: String,
    pub if_id: u32,
    pub fwmark: u8,
    pub route_table: u32,
    pub mtu: u16,
    pub mss: u16,
    pub route_mode: String,
    pub dns_mode: String,
    pub cn_dns: String,
    pub overseas_dns: Vec<String>,
    pub block_dot: bool,
    pub force_overseas_ipv4: bool,
    pub encap: bool,
}

impl PortableIpsecGwConfig {
    fn from_ipsec_cfg(cfg: IpsecGwConfig, enabled_marker: bool) -> Self {
        Self {
            enabled: cfg.enabled || enabled_marker,
            server_v4: cfg.server_v4,
            server_v6: cfg.server_v6,
            local_id: cfg.local_id,
            remote_id: cfg.remote_id,
            auth_mode: cfg.auth_mode,
            psk: cfg.psk,
            tunnel_v4: cfg.tunnel_v4,
            tunnel_v6: cfg.tunnel_v6,
            if_id: cfg.if_id,
            fwmark: cfg.fwmark,
            route_table: cfg.route_table,
            mtu: cfg.mtu,
            mss: cfg.mss,
            route_mode: cfg.route_mode,
            dns_mode: cfg.dns_mode,
            cn_dns: cfg.cn_dns,
            overseas_dns: cfg.overseas_dns,
            block_dot: cfg.block_dot,
            force_overseas_ipv4: cfg.force_overseas_ipv4,
            encap: cfg.encap,
        }
    }

    fn to_ipsec_cfg(&self, preserved_wan_iface: String) -> IpsecGwConfig {
        IpsecGwConfig {
            enabled: self.enabled,
            server_v4: self.server_v4.clone(),
            server_v6: self.server_v6.clone(),
            local_id: self.local_id.clone(),
            remote_id: self.remote_id.clone(),
            auth_mode: self.auth_mode.clone(),
            psk: self.psk.clone(),
            tunnel_v4: self.tunnel_v4.clone(),
            tunnel_v6: self.tunnel_v6.clone(),
            if_id: self.if_id,
            fwmark: self.fwmark,
            route_table: self.route_table,
            mtu: self.mtu,
            mss: self.mss,
            route_mode: self.route_mode.clone(),
            dns_mode: self.dns_mode.clone(),
            cn_dns: self.cn_dns.clone(),
            overseas_dns: self.overseas_dns.clone(),
            block_dot: self.block_dot,
            force_overseas_ipv4: self.force_overseas_ipv4,
            encap: self.encap,
            wan_iface: preserved_wan_iface,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableDnsHost {
    pub domain: String,
    pub ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableDnsConfig {
    pub servers: Vec<String>,
    pub cachesize: Option<u32>,
    pub optimistic_cache: bool,
    pub rebind_protection: bool,
    pub noresolv: bool,
    pub dnssec: bool,
    pub hosts: Vec<PortableDnsHost>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableDhcpLease {
    pub name: String,
    pub macs: Vec<String>,
    pub ip: String,
    pub leasetime: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortablePortForward {
    pub name: String,
    pub proto: String,
    pub src: String,
    pub src_dport: String,
    pub dest: String,
    pub dest_ip: String,
    pub dest_port: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableProxyDirect {
    pub app: String,
    pub direct_offload: bool,
    pub direct_cidrs_v4: Vec<String>,
    pub direct_cidrs_v6: Vec<String>,
}

/// Complete hardware-agnostic FerroOS logical configuration bundle (`ferro.vault.v1`).
///
/// Strictly contains ZERO hardware-bound identifiers (`macaddr`, `phy*`, `path`, `mt7996e`,
/// `mtd`/caldata, `board_name`, or physical WAN/LAN port names).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultBundle {
    pub exported_at_sec: u64,
    pub wan: Vec<PortableWanConfig>,
    pub wifi: Option<PortableWifiConfig>,
    pub ipsec_gw: Option<PortableIpsecGwConfig>,
    pub dns: Option<PortableDnsConfig>,
    pub dhcp_leases: Vec<PortableDhcpLease>,
    pub port_forwards: Vec<PortablePortForward>,
    pub proxy_direct: Vec<PortableProxyDirect>,
    pub panel_led: Option<bool>,
}

impl VaultBundle {
    /// Extract ONLY portable logical settings from `sysroot` (or live `/`).
    pub fn extract_from_sysroot(sysroot: Option<&Path>) -> Self {
        let root = sysroot.unwrap_or_else(|| Path::new("/"));
        Self {
            exported_at_sec: realtime_sec(),
            wan: extract_portable_wan(root),
            wifi: extract_portable_wifi(root),
            ipsec_gw: extract_portable_ipsec(root),
            dns: extract_portable_dns(root),
            dhcp_leases: extract_portable_dhcp_leases(root),
            port_forwards: extract_portable_port_forwards(root),
            proxy_direct: extract_portable_proxy_direct(root),
            panel_led: extract_portable_panel_led(root),
        }
    }

    /// Deterministic compact JSON serialization for encryption inside `FERROVAULT1`.
    pub fn to_json_string(&self) -> String {
        let mut w = JsonWriter::with_capacity(2048);
        w.begin_obj();
        w.kv_str("schema", VAULT_SCHEMA_ID);
        w.kv_u64("schema_version", VAULT_SCHEMA_VERSION);
        w.kv_u64("exported_at_sec", self.exported_at_sec);

        w.key_arr("wan");
        for wan in &self.wan {
            w.begin_obj();
            w.kv_str("logical_id", &wan.logical_id);
            w.kv_str("proto", &wan.proto);
            if !wan.username.is_empty() {
                w.kv_str("username", &wan.username);
            }
            if !wan.password.is_empty() {
                w.kv_str("password", &wan.password);
            }
            if !wan.service.is_empty() {
                w.kv_str("service", &wan.service);
            }
            if !wan.ac.is_empty() {
                w.kv_str("ac", &wan.ac);
            }
            if let Some(ref v6) = wan.ipv6 {
                w.kv_str("ipv6", v6);
            }
            if let Some(pd) = wan.peerdns {
                w.kv_bool("peerdns", pd);
            }
            if !wan.dns.is_empty() {
                w.key_arr("dns");
                for d in &wan.dns {
                    w.val_str(d);
                }
                w.end_arr();
            }
            if let Some(mtu) = wan.mtu {
                w.kv_u64("mtu", mtu as u64);
            }
            if let Some(metric) = wan.metric {
                w.kv_u64("metric", metric as u64);
            }
            if let Some(ref ka) = wan.keepalive {
                w.kv_str("keepalive", ka);
            }
            if let Some(ref ip) = wan.ipaddr {
                w.kv_str("ipaddr", ip);
            }
            if let Some(ref nm) = wan.netmask {
                w.kv_str("netmask", nm);
            }
            if let Some(ref gw) = wan.gateway {
                w.kv_str("gateway", gw);
            }
            if let Some(ref ra) = wan.reqaddress {
                w.kv_str("reqaddress", ra);
            }
            if let Some(ref rp) = wan.reqprefix {
                w.kv_str("reqprefix", rp);
            }
            w.end_obj();
        }
        w.end_arr();

        match &self.wifi {
            Some(wifi) => {
                w.key_obj("wifi");
                w.kv_str("country", &wifi.country);
                w.key_arr("ssids");
                for ap in &wifi.ssids {
                    w.begin_obj();
                    w.kv_str("band", &ap.band);
                    w.kv_str("ssid", &ap.ssid);
                    w.kv_str("encryption", &ap.encryption);
                    if !ap.key.is_empty() {
                        w.kv_str("key", &ap.key);
                    }
                    w.kv_bool("hidden", ap.hidden);
                    w.kv_bool("isolate", ap.isolate);
                    w.kv_bool("disabled", ap.disabled);
                    w.kv_bool("ieee80211r", ap.ieee80211r);
                    w.kv_bool("ieee80211k", ap.ieee80211k);
                    w.kv_bool("mlo", ap.mlo);
                    w.end_obj();
                }
                w.end_arr();
                w.end_obj();
            }
            None => w.kv_null("wifi"),
        }

        match &self.ipsec_gw {
            Some(ig) => {
                w.key_obj("ipsec_gw");
                w.kv_bool("enabled", ig.enabled);
                match &ig.server_v4 {
                    Some(v4) => w.kv_str("server_v4", v4),
                    None => w.kv_null("server_v4"),
                }
                match &ig.server_v6 {
                    Some(v6) => w.kv_str("server_v6", v6),
                    None => w.kv_null("server_v6"),
                }
                w.kv_str("local_id", &ig.local_id);
                w.kv_str("remote_id", &ig.remote_id);
                w.kv_str("auth_mode", &ig.auth_mode);
                if !ig.psk.is_empty() {
                    w.kv_str("psk", &ig.psk);
                }
                w.kv_str("tunnel_v4", &ig.tunnel_v4);
                w.kv_str("tunnel_v6", &ig.tunnel_v6);
                w.kv_u64("if_id", ig.if_id as u64);
                w.kv_u64("fwmark", ig.fwmark as u64);
                w.kv_u64("route_table", ig.route_table as u64);
                w.kv_u64("mtu", ig.mtu as u64);
                w.kv_u64("mss", ig.mss as u64);
                w.kv_str("route_mode", &ig.route_mode);
                w.kv_str("dns_mode", &ig.dns_mode);
                w.kv_str("cn_dns", &ig.cn_dns);
                w.key_arr("overseas_dns");
                for dns in &ig.overseas_dns {
                    w.val_str(dns);
                }
                w.end_arr();
                w.kv_bool("block_dot", ig.block_dot);
                w.kv_bool("force_overseas_ipv4", ig.force_overseas_ipv4);
                w.kv_bool("encap", ig.encap);
                w.end_obj();
            }
            None => w.kv_null("ipsec_gw"),
        }

        match &self.dns {
            Some(dns) => {
                w.key_obj("dns");
                w.key_arr("servers");
                for s in &dns.servers {
                    w.val_str(s);
                }
                w.end_arr();
                match dns.cachesize {
                    Some(sz) => w.kv_u64("cachesize", sz as u64),
                    None => w.kv_null("cachesize"),
                }
                w.kv_bool("optimistic_cache", dns.optimistic_cache);
                w.kv_bool("rebind_protection", dns.rebind_protection);
                w.kv_bool("noresolv", dns.noresolv);
                w.kv_bool("dnssec", dns.dnssec);
                w.key_arr("hosts");
                for h in &dns.hosts {
                    w.begin_obj();
                    w.kv_str("domain", &h.domain);
                    w.kv_str("ip", &h.ip);
                    w.end_obj();
                }
                w.end_arr();
                w.end_obj();
            }
            None => w.kv_null("dns"),
        }

        w.key_arr("dhcp_leases");
        for lease in &self.dhcp_leases {
            w.begin_obj();
            if !lease.name.is_empty() {
                w.kv_str("name", &lease.name);
            }
            w.key_arr("macs");
            for m in &lease.macs {
                w.val_str(m);
            }
            w.end_arr();
            w.kv_str("ip", &lease.ip);
            if let Some(ref lt) = lease.leasetime {
                w.kv_str("leasetime", lt);
            }
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("port_forwards");
        for pf in &self.port_forwards {
            w.begin_obj();
            w.kv_str("name", &pf.name);
            w.kv_str("proto", &pf.proto);
            w.kv_str("src", &pf.src);
            w.kv_str("src_dport", &pf.src_dport);
            w.kv_str("dest", &pf.dest);
            w.kv_str("dest_ip", &pf.dest_ip);
            w.kv_str("dest_port", &pf.dest_port);
            w.kv_bool("enabled", pf.enabled);
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("proxy_direct");
        for px in &self.proxy_direct {
            w.begin_obj();
            w.kv_str("app", &px.app);
            w.kv_bool("direct_offload", px.direct_offload);
            w.key_arr("direct_cidrs_v4");
            for c in &px.direct_cidrs_v4 {
                w.val_str(c);
            }
            w.end_arr();
            w.key_arr("direct_cidrs_v6");
            for c in &px.direct_cidrs_v6 {
                w.val_str(c);
            }
            w.end_arr();
            w.end_obj();
        }
        w.end_arr();

        match self.panel_led {
            Some(en) => w.kv_bool("panel_led", en),
            None => w.kv_null("panel_led"),
        }

        w.end_obj();
        w.into_string()
    }

    /// Parse and strictly validate a decrypted JSON bundle against injection & forbidden hardware fields.
    pub fn from_json_str(raw: &str) -> Result<Self, VaultError> {
        let root = parse_json_strict(raw)
            .map_err(|e| VaultError::validation(format!("malformed vault JSON: {e}")))?;
        let Some(_) = root.as_obj() else {
            return Err(VaultError::validation("vault payload root must be a JSON object"));
        };

        // Zero-Trust guard: recursively reject any hardware-bound key anywhere in the JSON tree.
        reject_forbidden_hw_keys(&root)?;

        let schema = root
            .get_str("schema")
            .ok_or_else(|| VaultError::validation("vault payload missing 'schema' string"))?;
        if schema != VAULT_SCHEMA_ID {
            return Err(VaultError::unsupported_version(format!(
                "unsupported vault schema '{schema}' (expected '{VAULT_SCHEMA_ID}')"
            )));
        }
        let schema_ver = root
            .get_u64("schema_version")
            .ok_or_else(|| VaultError::validation("vault payload missing 'schema_version'"))?;
        if schema_ver != VAULT_SCHEMA_VERSION {
            return Err(VaultError::unsupported_version(format!(
                "unsupported vault schema_version {schema_ver} (expected {VAULT_SCHEMA_VERSION})"
            )));
        }

        let exported_at_sec = root.get_u64("exported_at_sec").unwrap_or(0);
        let wan = parse_wan_list(root.get("wan"))?;
        let wifi = parse_wifi_cfg(root.get("wifi"))?;
        let ipsec_gw = parse_ipsec_cfg(root.get("ipsec_gw"))?;
        let dns = parse_dns_cfg(root.get("dns"))?;
        let dhcp_leases = parse_dhcp_leases(root.get("dhcp_leases"))?;
        let port_forwards = parse_port_forwards(root.get("port_forwards"))?;
        let proxy_direct = parse_proxy_direct(root.get("proxy_direct"))?;
        let panel_led = match root.get("panel_led") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Bool(b)) => Some(*b),
            Some(_) => {
                return Err(VaultError::validation("panel_led must be boolean or null"));
            }
        };

        let bundle = Self {
            exported_at_sec,
            wan,
            wifi,
            ipsec_gw,
            dns,
            dhcp_leases,
            port_forwards,
            proxy_direct,
            panel_led,
        };
        bundle.validate()?;
        Ok(bundle)
    }

    /// Strictly validate every field of this bundle against UCI/shell/config injection.
    pub fn validate(&self) -> Result<(), VaultError> {
        // 1. WAN
        if self.wan.len() > MAX_WAN_ENTRIES {
            return Err(VaultError::validation("too many WAN entries in vault"));
        }
        let mut seen_wan = BTreeSet::new();
        for w in &self.wan {
            if !is_valid_portable_wan_id(&w.logical_id) {
                return Err(VaultError::validation(format!(
                    "disallowed WAN logical_id '{}'",
                    w.logical_id
                )));
            }
            if !seen_wan.insert(w.logical_id.as_str()) {
                return Err(VaultError::validation(format!(
                    "duplicate WAN logical_id '{}'",
                    w.logical_id
                )));
            }
            if !matches!(w.proto.as_str(), "pppoe" | "dhcp" | "static" | "dhcpv6") {
                return Err(VaultError::validation(format!(
                    "unsupported WAN proto '{}' on '{}'",
                    w.proto, w.logical_id
                )));
            }
            for (field, val) in [
                ("username", w.username.as_str()),
                ("password", w.password.as_str()),
                ("service", w.service.as_str()),
                ("ac", w.ac.as_str()),
            ] {
                if !is_safe_secret_or_text(val, 128) {
                    return Err(VaultError::validation(format!(
                        "invalid WAN {field} on '{}'",
                        w.logical_id
                    )));
                }
            }
            if let Some(ref v6) = w.ipv6 {
                if !matches!(v6.as_str(), "auto" | "1" | "0") {
                    return Err(VaultError::validation("invalid WAN ipv6 mode"));
                }
            }
            if w.dns.len() > 16 {
                return Err(VaultError::validation("too many WAN DNS servers"));
            }
            for d in &w.dns {
                if d.parse::<IpAddr>().is_err() {
                    return Err(VaultError::validation(format!("invalid WAN DNS IP '{d}'")));
                }
            }
            if let Some(mtu) = w.mtu {
                if !(576..=9000).contains(&mtu) {
                    return Err(VaultError::validation(format!("invalid WAN MTU {mtu}")));
                }
            }
            if let Some(ref ka) = w.keepalive {
                if !is_valid_keepalive(ka) {
                    return Err(VaultError::validation("invalid WAN keepalive syntax"));
                }
            }
            if w.proto == "static" {
                let ip = w.ipaddr.as_deref().unwrap_or("");
                if ip.parse::<Ipv4Addr>().is_err() {
                    return Err(VaultError::validation("static WAN requires valid IPv4 ipaddr"));
                }
                if let Some(ref nm) = w.netmask {
                    if !is_valid_ipv4_netmask(nm) {
                        return Err(VaultError::validation("invalid static WAN netmask"));
                    }
                }
                if let Some(ref gw) = w.gateway {
                    if gw.parse::<Ipv4Addr>().is_err() {
                        return Err(VaultError::validation("invalid static WAN gateway"));
                    }
                }
            }
            if let Some(ref ra) = w.reqaddress {
                if !matches!(ra.as_str(), "try" | "force" | "none") {
                    return Err(VaultError::validation("invalid DHCPv6 reqaddress"));
                }
            }
            if let Some(ref rp) = w.reqprefix {
                if rp != "auto" && rp != "no" {
                    let ok = rp.parse::<u8>().is_ok_and(|p| (32..=64).contains(&p));
                    if !ok {
                        return Err(VaultError::validation("invalid DHCPv6 reqprefix"));
                    }
                }
            }
        }

        // 2. Wi-Fi
        if let Some(ref wifi) = self.wifi {
            if wifi.country.len() != 2 || !wifi.country.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(VaultError::validation(
                    "Wi-Fi country code must be 2 uppercase ASCII letters",
                ));
            }
            if wifi.ssids.len() > MAX_WIFI_SSIDS {
                return Err(VaultError::validation("too many Wi-Fi SSIDs in vault"));
            }
            let mut any_mlo = false;
            let mut any_11r = false;
            for ap in &wifi.ssids {
                if !matches!(ap.band.as_str(), "2g" | "5g" | "6g" | "dual") {
                    return Err(VaultError::validation(format!(
                        "unsupported Wi-Fi band '{}'",
                        ap.band
                    )));
                }
                if ap.ssid.is_empty() || !is_safe_secret_or_text(&ap.ssid, 32) {
                    return Err(VaultError::validation(
                        "Wi-Fi SSID must be 1..=32 bytes without control characters",
                    ));
                }
                if !matches!(
                    ap.encryption.as_str(),
                    "sae"
                        | "sae-compat"
                        | "sae-mixed"
                        | "psk2"
                        | "psk-mixed"
                        | "psk2+ccmp"
                        | "none"
                        | "owe"
                ) {
                    return Err(VaultError::validation(format!(
                        "unsupported Wi-Fi encryption '{}'",
                        ap.encryption
                    )));
                }
                let needs_key = ap.encryption.starts_with("psk") || ap.encryption.starts_with("sae");
                if needs_key {
                    let len = ap.key.len();
                    let is_64_hex = len == 64 && ap.key.bytes().all(|b| b.is_ascii_hexdigit());
                    let len_ok = (8..=63).contains(&len)
                        || (ap.encryption.starts_with("psk") && is_64_hex);
                    if !len_ok || !is_safe_secret_or_text(&ap.key, 64) {
                        return Err(VaultError::validation(
                            "Wi-Fi passphrase length must be 8..=63 bytes without control characters",
                        ));
                    }
                } else if !ap.key.is_empty() {
                    return Err(VaultError::validation(
                        "open/OWE Wi-Fi SSID must not carry a passphrase",
                    ));
                }
                if !ap.disabled && ap.mlo {
                    any_mlo = true;
                    if ap.ieee80211r {
                        return Err(VaultError::conflict(
                            "MLO_11R_CONFLICT",
                            "Wi-Fi 7 MLO and 802.11r cannot both be enabled",
                        ));
                    }
                }
                if !ap.disabled && ap.ieee80211r {
                    any_11r = true;
                }
            }
            if any_mlo && any_11r {
                return Err(VaultError::conflict(
                    "MLO_11R_CONFLICT",
                    "Wi-Fi 7 MLO and 802.11r cannot coexist across active SSIDs",
                ));
            }
        }

        // 3. IPsec Gateway
        if let Some(ref ig) = self.ipsec_gw {
            let cfg = ig.to_ipsec_cfg(String::new());
            ferro_ipsec::validate_config(&cfg).map_err(|_| {
                VaultError::validation("invalid IPsec gateway configuration in vault")
            })?;
        }

        // 4. DNS Policy + Optimistic Cache
        if let Some(ref dns) = self.dns {
            if dns.servers.len() > MAX_DNS_SERVERS {
                return Err(VaultError::validation("too many DNS servers in vault"));
            }
            let mut has_global = false;
            for srv in &dns.servers {
                if !is_valid_dnsmasq_server(srv) {
                    return Err(VaultError::validation(format!(
                        "invalid DNS server entry '{srv}'"
                    )));
                }
                if !srv.starts_with('/') {
                    has_global = true;
                }
            }
            if let Some(sz) = dns.cachesize {
                if sz > 10_000 {
                    return Err(VaultError::validation("DNS cachesize exceeds 10000"));
                }
                if dns.optimistic_cache && sz == 0 {
                    return Err(VaultError::validation(
                        "optimistic_cache cannot be enabled when cachesize is 0",
                    ));
                }
            }
            if dns.noresolv && !has_global {
                return Err(VaultError::validation(
                    "noresolv=true requires at least one global upstream DNS server",
                ));
            }
            if dns.hosts.len() > MAX_DNS_HOSTS {
                return Err(VaultError::validation("too many DNS host overrides in vault"));
            }
            for h in &dns.hosts {
                if !is_valid_domain_name(&h.domain) {
                    return Err(VaultError::validation(format!(
                        "invalid DNS host domain '{}'",
                        h.domain
                    )));
                }
                if h.ip.parse::<IpAddr>().is_err() {
                    return Err(VaultError::validation(format!(
                        "invalid DNS host IP '{}'",
                        h.ip
                    )));
                }
            }
        }

        // 5. DHCP Static Leases
        if self.dhcp_leases.len() > MAX_DHCP_LEASES {
            return Err(VaultError::validation("too many DHCP static leases in vault"));
        }
        for lease in &self.dhcp_leases {
            if !lease.name.is_empty() && !is_valid_rfc1123_hostname(&lease.name) {
                return Err(VaultError::validation(format!(
                    "invalid DHCP lease hostname '{}'",
                    lease.name
                )));
            }
            if lease.macs.is_empty() || lease.macs.len() > 8 {
                return Err(VaultError::validation(
                    "DHCP static lease must have 1..=8 MAC addresses",
                ));
            }
            for mac in &lease.macs {
                if !is_valid_mac(mac) {
                    return Err(VaultError::validation(format!(
                        "invalid DHCP lease MAC '{mac}'"
                    )));
                }
            }
            if lease.ip != "ignore" && lease.ip.parse::<Ipv4Addr>().is_err() {
                return Err(VaultError::validation(format!(
                    "invalid DHCP lease IPv4 '{}'",
                    lease.ip
                )));
            }
            if let Some(ref lt) = lease.leasetime {
                if !is_valid_leasetime(lt) {
                    return Err(VaultError::validation(format!(
                        "invalid DHCP leasetime '{lt}'"
                    )));
                }
            }
        }

        // 6. Firewall Port Forwards
        if self.port_forwards.len() > MAX_PORT_FORWARDS {
            return Err(VaultError::validation("too many port forwards in vault"));
        }
        for pf in &self.port_forwards {
            if pf.name.is_empty() || !is_safe_label_no_shell(&pf.name, 64) {
                return Err(VaultError::validation("invalid port forward rule name"));
            }
            if !matches!(
                pf.proto.as_str(),
                "tcp" | "udp" | "tcp udp" | "udp tcp" | "tcpudp" | "icmp" | "all"
            ) {
                return Err(VaultError::validation(format!(
                    "unsupported port forward proto '{}'",
                    pf.proto
                )));
            }
            if !is_valid_uci_ident(&pf.src) || !is_valid_uci_ident(&pf.dest) {
                return Err(VaultError::validation("invalid firewall zone name in port forward"));
            }
            if !is_valid_port_spec_multi(&pf.src_dport) {
                return Err(VaultError::validation(format!(
                    "invalid port forward src_dport '{}'",
                    pf.src_dport
                )));
            }
            if !pf.dest_port.is_empty() && !is_valid_port_spec_multi(&pf.dest_port) {
                return Err(VaultError::validation(format!(
                    "invalid port forward dest_port '{}'",
                    pf.dest_port
                )));
            }
            let Ok(dst_ip) = pf.dest_ip.parse::<Ipv4Addr>() else {
                return Err(VaultError::validation(format!(
                    "invalid port forward dest_ip '{}'",
                    pf.dest_ip
                )));
            };
            if dst_ip.is_unspecified() || dst_ip.is_multicast() {
                return Err(VaultError::validation("disallowed port forward dest_ip"));
            }
        }

        // 7. Proxy Direct CIDRs
        let mut seen_apps = BTreeSet::new();
        for px in &self.proxy_direct {
            if !PROXY_APPS.contains(&px.app.as_str()) {
                return Err(VaultError::validation(format!(
                    "unsupported proxy engine '{}'",
                    px.app
                )));
            }
            if !seen_apps.insert(px.app.as_str()) {
                return Err(VaultError::validation(format!(
                    "duplicate proxy_direct entry for '{}'",
                    px.app
                )));
            }
            if px.direct_cidrs_v4.len() > MAX_PROXY_DIRECT_CIDRS
                || px.direct_cidrs_v6.len() > MAX_PROXY_DIRECT_CIDRS
            {
                return Err(VaultError::validation("too many proxy direct CIDRs in vault"));
            }
            for c4 in &px.direct_cidrs_v4 {
                if !is_valid_nonzero_cidr4(c4) {
                    return Err(VaultError::validation(format!(
                        "invalid proxy direct IPv4 CIDR '{c4}'"
                    )));
                }
            }
            for c6 in &px.direct_cidrs_v6 {
                if !is_valid_nonzero_cidr6(c6) {
                    return Err(VaultError::validation(format!(
                        "invalid proxy direct IPv6 CIDR '{c6}'"
                    )));
                }
            }
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Extraction helpers (strict hardware stripping)
// ---------------------------------------------------------------------------

fn is_uci_truthy(v: Option<&str>) -> bool {
    matches!(v, Some("1" | "true" | "yes" | "on"))
}

fn is_uci_falsy(v: Option<&str>) -> bool {
    matches!(v, Some("0" | "false" | "no" | "off"))
}

fn extract_portable_wan(root: &Path) -> Vec<PortableWanConfig> {
    let Ok(pkg) = UciPackage::load(root, "network") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for sec in pkg.sections_of_type("interface") {
        let Some(name) = sec.name() else {
            continue;
        };
        if !is_valid_portable_wan_id(name) {
            continue;
        }
        let proto = sec.get("proto").unwrap_or("none").trim();
        if !matches!(proto, "pppoe" | "dhcp" | "static" | "dhcpv6") {
            continue;
        }
        // Strictly strip: `device`, `ifname`, `macaddr`, hardware VLAN/DSA bindings!
        let mut dns: Vec<String> = Vec::new();
        for item in sec.get_list("dns") {
            for tok in item.split_ascii_whitespace() {
                if tok.parse::<IpAddr>().is_ok() && !dns.iter().any(|x| x == tok) {
                    dns.push(tok.to_string());
                }
            }
        }
        if let Some(scalar) = sec.get("dns") {
            for tok in scalar.split(|c: char| c.is_ascii_whitespace() || c == ',') {
                if tok.parse::<IpAddr>().is_ok() && !dns.iter().any(|x| x == tok) {
                    dns.push(tok.to_string());
                }
            }
        }
        let peerdns = match sec.get("peerdns") {
            Some(v) if is_uci_truthy(Some(v)) => Some(true),
            Some(v) if is_uci_falsy(Some(v)) => Some(false),
            _ => None,
        };
        let ipv6 = sec
            .get("ipv6")
            .map(str::trim)
            .filter(|v| matches!(*v, "auto" | "1" | "0"))
            .map(str::to_string);
        let mtu = sec
            .get("mtu")
            .and_then(|v| v.trim().parse::<u16>().ok())
            .filter(|&m| (576..=9000).contains(&m));
        let metric = sec.get("metric").and_then(|v| v.trim().parse::<u16>().ok());
        let keepalive = sec
            .get("keepalive")
            .map(str::trim)
            .filter(|v| is_valid_keepalive(v))
            .map(str::to_string);

        let (ipaddr, netmask, gateway) = if proto == "static" {
            (
                sec.get("ipaddr")
                    .map(str::trim)
                    .filter(|v| v.parse::<Ipv4Addr>().is_ok())
                    .map(str::to_string),
                sec.get("netmask")
                    .map(str::trim)
                    .filter(|v| is_valid_ipv4_netmask(v))
                    .map(str::to_string),
                sec.get("gateway")
                    .map(str::trim)
                    .filter(|v| v.parse::<Ipv4Addr>().is_ok())
                    .map(str::to_string),
            )
        } else {
            (None, None, None)
        };
        let reqaddress = if proto == "dhcpv6" {
            sec.get("reqaddress")
                .map(str::trim)
                .filter(|v| matches!(*v, "try" | "force" | "none"))
                .map(str::to_string)
        } else {
            None
        };
        let reqprefix = if proto == "dhcpv6" {
            sec.get("reqprefix")
                .map(str::trim)
                .filter(|v| {
                    *v == "auto"
                        || *v == "no"
                        || v.parse::<u8>().is_ok_and(|p| (32..=64).contains(&p))
                })
                .map(str::to_string)
        } else {
            None
        };

        out.push(PortableWanConfig {
            logical_id: name.to_string(),
            proto: proto.to_string(),
            username: if proto == "pppoe" {
                sec.get("username").unwrap_or("").to_string()
            } else {
                String::new()
            },
            password: if proto == "pppoe" {
                sec.get("password").unwrap_or("").to_string()
            } else {
                String::new()
            },
            service: if proto == "pppoe" {
                sec.get("service").unwrap_or("").to_string()
            } else {
                String::new()
            },
            ac: if proto == "pppoe" {
                sec.get("ac").unwrap_or("").to_string()
            } else {
                String::new()
            },
            ipv6,
            peerdns,
            dns,
            mtu,
            metric,
            keepalive: if proto == "pppoe" { keepalive } else { None },
            ipaddr,
            netmask,
            gateway,
            reqaddress,
            reqprefix,
        });
        if out.len() >= MAX_WAN_ENTRIES {
            break;
        }
    }
    out
}

fn infer_radio_band(sec: &ferro_common::uci::UciSection, idx: usize) -> &'static str {
    if let Some(band) = sec.get("band") {
        let lower = band.trim().to_ascii_lowercase();
        if lower.contains("6g") {
            return "6g";
        }
        if lower.contains("5g") {
            return "5g";
        }
        if lower.contains("2g") {
            return "2g";
        }
    }
    if let Some(hwmode) = sec.get("hwmode") {
        let lower = hwmode.trim().to_ascii_lowercase();
        if lower.contains('a') {
            return "5g";
        }
        if lower.contains('g') || lower.contains('b') {
            return "2g";
        }
    }
    match idx {
        0 => "2g",
        1 => "5g",
        _ => "6g",
    }
}

fn extract_portable_wifi(root: &Path) -> Option<PortableWifiConfig> {
    let pkg = UciPackage::load(root, "wireless").ok()?;
    let radios = pkg.sections_of_type("wifi-device");
    if radios.is_empty() {
        return None;
    }

    let mut radio_bands: BTreeMap<String, String> = BTreeMap::new();
    let mut country = String::from("CN");
    for (idx, radio) in radios.iter().enumerate() {
        let band = infer_radio_band(radio, idx).to_string();
        if let Some(name) = radio.name() {
            radio_bands.insert(name.to_string(), band);
        }
        if let Some(cc) = radio.get("country").map(str::trim) {
            if cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_uppercase()) {
                country = cc.to_string();
            }
        }
    }

    let mut ssids = Vec::new();
    for iface in pkg.sections_of_type("wifi-iface") {
        let mode = iface.get("mode").unwrap_or("ap").trim();
        if mode != "ap" {
            continue;
        }
        let Some(ssid) = iface.get("ssid").filter(|s| !s.is_empty()) else {
            continue;
        };
        if !is_safe_secret_or_text(ssid, 32) {
            continue;
        }
        let encryption = iface.get("encryption").unwrap_or("none").trim();
        if !matches!(
            encryption,
            "sae" | "sae-compat" | "sae-mixed" | "psk2" | "psk-mixed" | "psk2+ccmp" | "none" | "owe"
        ) {
            continue;
        }
        let key = if matches!(encryption, "none" | "owe") {
            String::new()
        } else {
            iface.get("key").unwrap_or("").to_string()
        };

        let mut devs: Vec<&str> = iface.get_list("device");
        if let Some(d) = iface.get("device") {
            for tok in d.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                let t = tok.trim();
                if !t.is_empty() && !devs.contains(&t) {
                    devs.push(t);
                }
            }
        }
        let is_mlo = is_uci_truthy(iface.get("mlo"))
            || iface.name() == Some("zte_wifi7_mlo")
            || devs.len() > 1;
        let band = if devs.len() > 1 || is_mlo {
            "dual".to_string()
        } else {
            devs.first()
                .and_then(|d| radio_bands.get(*d))
                .cloned()
                .unwrap_or_else(|| "5g".to_string())
        };

        ssids.push(PortableWifiSsid {
            band,
            ssid: ssid.to_string(),
            encryption: encryption.to_string(),
            key,
            hidden: is_uci_truthy(iface.get("hidden")),
            isolate: is_uci_truthy(iface.get("isolate")),
            disabled: is_uci_truthy(iface.get("disabled")),
            ieee80211r: !is_mlo && is_uci_truthy(iface.get("ieee80211r")),
            ieee80211k: is_uci_truthy(iface.get("ieee80211k")),
            mlo: is_mlo,
        });
        if ssids.len() >= MAX_WIFI_SSIDS {
            break;
        }
    }

    if ssids.is_empty() {
        None
    } else {
        Some(PortableWifiConfig { country, ssids })
    }
}

fn extract_portable_ipsec(root: &Path) -> Option<PortableIpsecGwConfig> {
    let uci_path = root.join("etc/config/ipsec_gw");
    let enabled_marker = root.join("etc/ipsec-gw/enabled").exists();
    if !uci_path.exists() && !enabled_marker {
        return None;
    }
    let cfg = ferro_ipsec::config::load_config(root).ok()?;
    let has_server = cfg.server_v4.as_deref().is_some_and(|s| !s.is_empty())
        || cfg.server_v6.as_deref().is_some_and(|s| !s.is_empty());
    if !has_server && !cfg.enabled && !enabled_marker && cfg.psk.is_empty() {
        return None;
    }
    // Strictly strips `wan_iface` / `wan_dev` inside `PortableIpsecGwConfig`.
    Some(PortableIpsecGwConfig::from_ipsec_cfg(cfg, enabled_marker))
}

fn extract_portable_dns(root: &Path) -> Option<PortableDnsConfig> {
    let pkg = UciPackage::load(root, "dhcp").ok()?;
    let dm = pkg.sections_of_type("dnsmasq").into_iter().next();
    let domain_secs = pkg.sections_of_type("domain");
    if dm.is_none() && domain_secs.is_empty() {
        return None;
    }

    let mut servers = Vec::new();
    let mut cachesize = None;
    let mut optimistic_cache = false;
    let mut rebind_protection = true;
    let mut noresolv = false;
    let mut dnssec = false;

    if let Some(d) = dm {
        for item in d.get_list("server") {
            let t = item.trim();
            if is_valid_dnsmasq_server(t) && !servers.iter().any(|x| x == t) {
                servers.push(t.to_string());
            }
        }
        if let Some(single) = d.get("server") {
            for tok in single.split(|c: char| c.is_ascii_whitespace() || c == ',') {
                let t = tok.trim();
                if is_valid_dnsmasq_server(t) && !servers.iter().any(|x| x == t) {
                    servers.push(t.to_string());
                }
            }
        }
        cachesize = d
            .get("cachesize")
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&sz| sz <= 10_000);
        optimistic_cache = is_uci_truthy(d.get("optimistic_cache"));
        rebind_protection = !is_uci_falsy(d.get("rebind_protection"));
        noresolv = is_uci_truthy(d.get("noresolv"));
        dnssec = is_uci_truthy(d.get("dnssec")) || is_uci_truthy(d.get("proxydnssec"));
    }

    let mut hosts = Vec::new();
    for sec in domain_secs {
        let domain = sec.get("name").or_else(|| sec.name()).unwrap_or("").trim();
        let ip = sec.get("ip").unwrap_or("").trim();
        if is_valid_domain_name(domain) && ip.parse::<IpAddr>().is_ok() {
            hosts.push(PortableDnsHost {
                domain: domain.to_string(),
                ip: ip.to_string(),
            });
            if hosts.len() >= MAX_DNS_HOSTS {
                break;
            }
        }
    }

    Some(PortableDnsConfig {
        servers,
        cachesize,
        optimistic_cache,
        rebind_protection,
        noresolv,
        dnssec,
        hosts,
    })
}

fn extract_portable_dhcp_leases(root: &Path) -> Vec<PortableDhcpLease> {
    let Ok(pkg) = UciPackage::load(root, "dhcp") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for sec in pkg.sections_of_type("host") {
        let mut macs = Vec::new();
        for m in sec.get_list("mac") {
            for tok in m.split_ascii_whitespace() {
                let norm = tok.trim().to_ascii_lowercase();
                if is_valid_mac(&norm) && !macs.contains(&norm) {
                    macs.push(norm);
                }
            }
        }
        if let Some(m) = sec.get("mac") {
            for tok in m.split_ascii_whitespace() {
                let norm = tok.trim().to_ascii_lowercase();
                if is_valid_mac(&norm) && !macs.contains(&norm) {
                    macs.push(norm);
                }
            }
        }
        let ip = sec.get("ip").unwrap_or("").trim();
        if macs.is_empty() || (ip != "ignore" && ip.parse::<Ipv4Addr>().is_err()) {
            continue;
        }
        let name = sec
            .get("name")
            .map(str::trim)
            .filter(|n| is_valid_rfc1123_hostname(n))
            .unwrap_or("")
            .to_string();
        let leasetime = sec
            .get("leasetime")
            .map(str::trim)
            .filter(|lt| is_valid_leasetime(lt))
            .map(str::to_string);

        out.push(PortableDhcpLease {
            name,
            macs,
            ip: ip.to_string(),
            leasetime,
        });
        if out.len() >= MAX_DHCP_LEASES {
            break;
        }
    }
    out
}

fn is_dmz_section_name(name: &str) -> bool {
    name == "ferro_dmz" || name.starts_with("ferro_dmz_")
}

fn extract_portable_port_forwards(root: &Path) -> Vec<PortablePortForward> {
    let Ok(pkg) = UciPackage::load(root, "firewall") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for sec in pkg.sections_of_type("redirect") {
        let sec_name = sec.name().unwrap_or("");
        if is_dmz_section_name(sec_name) {
            continue;
        }
        if sec
            .get("target")
            .is_some_and(|t| t.eq_ignore_ascii_case("SNAT"))
        {
            continue;
        }
        let src_dport = sec.get("src_dport").unwrap_or("").trim();
        let dest_ip = sec.get("dest_ip").unwrap_or("").trim();
        if src_dport.is_empty() || dest_ip.is_empty() {
            continue;
        }
        if !is_valid_port_spec_multi(src_dport) || dest_ip.parse::<Ipv4Addr>().is_err() {
            continue;
        }
        let mut protos: Vec<&str> = sec.get_list("proto");
        if protos.is_empty() {
            if let Some(p) = sec.get("proto") {
                protos.push(p);
            }
        }
        let proto = if protos.is_empty() {
            "tcp udp".to_string()
        } else {
            protos
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        };
        if !matches!(
            proto.as_str(),
            "tcp" | "udp" | "tcp udp" | "udp tcp" | "tcpudp" | "icmp" | "all"
        ) {
            continue;
        }
        let name = sec
            .get("name")
            .or_else(|| sec.name())
            .unwrap_or("port_forward")
            .trim();
        if !is_safe_label_no_shell(name, 64) {
            continue;
        }
        let src = sec.get("src").unwrap_or("wan").trim();
        let dest = sec.get("dest").unwrap_or("lan").trim();
        if !is_valid_uci_ident(src) || !is_valid_uci_ident(dest) {
            continue;
        }
        let dest_port = sec.get("dest_port").unwrap_or(src_dport).trim();
        if !dest_port.is_empty() && !is_valid_port_spec_multi(dest_port) {
            continue;
        }
        let enabled = !is_uci_falsy(sec.get("enabled"));

        out.push(PortablePortForward {
            name: name.to_string(),
            proto,
            src: src.to_string(),
            src_dport: src_dport.to_string(),
            dest: dest.to_string(),
            dest_ip: dest_ip.to_string(),
            dest_port: dest_port.to_string(),
            enabled,
        });
        if out.len() >= MAX_PORT_FORWARDS {
            break;
        }
    }
    out
}

fn extract_portable_proxy_direct(root: &Path) -> Vec<PortableProxyDirect> {
    let mut out = Vec::new();
    for app in PROXY_APPS {
        let p = root.join(format!("etc/ferro/proxy-{app}.json"));
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(val) = parse_json_strict(&raw) else {
            continue;
        };
        let direct_offload = val.get_bool("direct_offload").unwrap_or(false);
        let v4: Vec<String> = val
            .get_array("direct_cidrs_v4")
            .unwrap_or(&[])
            .iter()
            .filter_map(|x| x.as_str().map(str::trim))
            .filter(|s| is_valid_nonzero_cidr4(s))
            .take(MAX_PROXY_DIRECT_CIDRS)
            .map(str::to_string)
            .collect();
        let v6: Vec<String> = val
            .get_array("direct_cidrs_v6")
            .unwrap_or(&[])
            .iter()
            .filter_map(|x| x.as_str().map(str::trim))
            .filter(|s| is_valid_nonzero_cidr6(s))
            .take(MAX_PROXY_DIRECT_CIDRS)
            .map(str::to_string)
            .collect();
        if direct_offload || !v4.is_empty() || !v6.is_empty() {
            out.push(PortableProxyDirect {
                app: app.to_string(),
                direct_offload,
                direct_cidrs_v4: v4,
                direct_cidrs_v6: v6,
            });
        }
    }
    out
}

fn extract_portable_panel_led(root: &Path) -> Option<bool> {
    let pkg = UciPackage::load(root, "system").ok()?;
    let sys_sec = pkg.sections_of_type("system").into_iter().last()?;
    let leds_off = sys_sec.get("leds_off")?;
    Some(!is_uci_truthy(Some(leds_off)))
}

// ---------------------------------------------------------------------------
// Strict JSON parsing & anti-injection validators
// ---------------------------------------------------------------------------

fn reject_forbidden_hw_keys(val: &JsonValue) -> Result<(), VaultError> {
    match val {
        JsonValue::Object(pairs) => {
            for (k, v) in pairs {
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_HW_KEYS.contains(&lower.as_str()) {
                    return Err(VaultError::validation(format!(
                        "forbidden hardware-bound key '{k}' rejected by zero-trust vault policy"
                    )));
                }
                reject_forbidden_hw_keys(v)?;
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                reject_forbidden_hw_keys(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn opt_str_field(obj: &JsonValue, key: &str) -> Result<Option<String>, VaultError> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(VaultError::validation(format!(
            "field '{key}' must be a string"
        ))),
    }
}

fn req_str_field(obj: &JsonValue, key: &str) -> Result<String, VaultError> {
    match obj.get(key) {
        Some(JsonValue::Str(s)) => Ok(s.clone()),
        _ => Err(VaultError::validation(format!(
            "missing or non-string required field '{key}'"
        ))),
    }
}

fn opt_bool_field(obj: &JsonValue, key: &str) -> Result<Option<bool>, VaultError> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(VaultError::validation(format!(
            "field '{key}' must be a boolean"
        ))),
    }
}

fn opt_u64_field(obj: &JsonValue, key: &str) -> Result<Option<u64>, VaultError> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| VaultError::validation(format!("field '{key}' must be an unsigned integer"))),
    }
}

fn opt_str_array(obj: &JsonValue, key: &str) -> Result<Vec<String>, VaultError> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(Vec::new()),
        Some(JsonValue::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    VaultError::validation(format!("array '{key}' must contain only strings"))
                })?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(VaultError::validation(format!(
            "field '{key}' must be an array of strings"
        ))),
    }
}

fn parse_wan_list(val: Option<&JsonValue>) -> Result<Vec<PortableWanConfig>, VaultError> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v
        .as_array()
        .ok_or_else(|| VaultError::validation("'wan' must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if item.as_obj().is_none() {
            return Err(VaultError::validation("each 'wan' item must be an object"));
        }
        let mtu = match opt_u64_field(item, "mtu")? {
            Some(n) => Some(u16::try_from(n).map_err(|_| VaultError::validation("WAN mtu out of range"))?),
            None => None,
        };
        let metric = match opt_u64_field(item, "metric")? {
            Some(n) => Some(u16::try_from(n).map_err(|_| VaultError::validation("WAN metric out of range"))?),
            None => None,
        };
        out.push(PortableWanConfig {
            logical_id: req_str_field(item, "logical_id")?,
            proto: req_str_field(item, "proto")?,
            username: opt_str_field(item, "username")?.unwrap_or_default(),
            password: opt_str_field(item, "password")?.unwrap_or_default(),
            service: opt_str_field(item, "service")?.unwrap_or_default(),
            ac: opt_str_field(item, "ac")?.unwrap_or_default(),
            ipv6: opt_str_field(item, "ipv6")?,
            peerdns: opt_bool_field(item, "peerdns")?,
            dns: opt_str_array(item, "dns")?,
            mtu,
            metric,
            keepalive: opt_str_field(item, "keepalive")?,
            ipaddr: opt_str_field(item, "ipaddr")?,
            netmask: opt_str_field(item, "netmask")?,
            gateway: opt_str_field(item, "gateway")?,
            reqaddress: opt_str_field(item, "reqaddress")?,
            reqprefix: opt_str_field(item, "reqprefix")?,
        });
    }
    Ok(out)
}

fn parse_wifi_cfg(val: Option<&JsonValue>) -> Result<Option<PortableWifiConfig>, VaultError> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    if v.as_obj().is_none() {
        return Err(VaultError::validation("'wifi' must be an object or null"));
    }
    let country = opt_str_field(v, "country")?.unwrap_or_else(|| "CN".to_string());
    let ssids_arr = v
        .get_array("ssids")
        .ok_or_else(|| VaultError::validation("'wifi.ssids' must be an array"))?;
    let mut ssids = Vec::with_capacity(ssids_arr.len());
    for item in ssids_arr {
        if item.as_obj().is_none() {
            return Err(VaultError::validation("each Wi-Fi SSID entry must be an object"));
        }
        ssids.push(PortableWifiSsid {
            band: req_str_field(item, "band")?,
            ssid: req_str_field(item, "ssid")?,
            encryption: req_str_field(item, "encryption")?,
            key: opt_str_field(item, "key")?.unwrap_or_default(),
            hidden: opt_bool_field(item, "hidden")?.unwrap_or(false),
            isolate: opt_bool_field(item, "isolate")?.unwrap_or(false),
            disabled: opt_bool_field(item, "disabled")?.unwrap_or(false),
            ieee80211r: opt_bool_field(item, "ieee80211r")?.unwrap_or(false),
            ieee80211k: opt_bool_field(item, "ieee80211k")?.unwrap_or(false),
            mlo: opt_bool_field(item, "mlo")?.unwrap_or(false),
        });
    }
    Ok(Some(PortableWifiConfig { country, ssids }))
}

fn parse_ipsec_cfg(val: Option<&JsonValue>) -> Result<Option<PortableIpsecGwConfig>, VaultError> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    if v.as_obj().is_none() {
        return Err(VaultError::validation("'ipsec_gw' must be an object or null"));
    }
    let def = IpsecGwConfig::default();
    let if_id = match opt_u64_field(v, "if_id")? {
        Some(n) => u32::try_from(n).map_err(|_| VaultError::validation("ipsec_gw if_id out of range"))?,
        None => def.if_id,
    };
    let fwmark = match opt_u64_field(v, "fwmark")? {
        Some(n) => u8::try_from(n).map_err(|_| VaultError::validation("ipsec_gw fwmark out of range"))?,
        None => def.fwmark,
    };
    let route_table = match opt_u64_field(v, "route_table")? {
        Some(n) => u32::try_from(n)
            .map_err(|_| VaultError::validation("ipsec_gw route_table out of range"))?,
        None => def.route_table,
    };
    let mtu = match opt_u64_field(v, "mtu")? {
        Some(n) => u16::try_from(n).map_err(|_| VaultError::validation("ipsec_gw mtu out of range"))?,
        None => def.mtu,
    };
    let mss = match opt_u64_field(v, "mss")? {
        Some(n) => u16::try_from(n).map_err(|_| VaultError::validation("ipsec_gw mss out of range"))?,
        None => def.mss,
    };
    let overseas_dns = if v.get("overseas_dns").is_some() {
        opt_str_array(v, "overseas_dns")?
    } else {
        def.overseas_dns
    };

    Ok(Some(PortableIpsecGwConfig {
        enabled: opt_bool_field(v, "enabled")?.unwrap_or(false),
        server_v4: opt_str_field(v, "server_v4")?.filter(|s| !s.is_empty()),
        server_v6: opt_str_field(v, "server_v6")?.filter(|s| !s.is_empty()),
        local_id: opt_str_field(v, "local_id")?.unwrap_or_default(),
        remote_id: opt_str_field(v, "remote_id")?.unwrap_or_default(),
        auth_mode: opt_str_field(v, "auth_mode")?.unwrap_or(def.auth_mode),
        psk: opt_str_field(v, "psk")?.unwrap_or_default(),
        tunnel_v4: opt_str_field(v, "tunnel_v4")?.unwrap_or(def.tunnel_v4),
        tunnel_v6: opt_str_field(v, "tunnel_v6")?.unwrap_or(def.tunnel_v6),
        if_id,
        fwmark,
        route_table,
        mtu,
        mss,
        route_mode: opt_str_field(v, "route_mode")?.unwrap_or(def.route_mode),
        dns_mode: opt_str_field(v, "dns_mode")?.unwrap_or(def.dns_mode),
        cn_dns: opt_str_field(v, "cn_dns")?.unwrap_or(def.cn_dns),
        overseas_dns,
        block_dot: opt_bool_field(v, "block_dot")?.unwrap_or(def.block_dot),
        force_overseas_ipv4: opt_bool_field(v, "force_overseas_ipv4")?
            .unwrap_or(def.force_overseas_ipv4),
        encap: opt_bool_field(v, "encap")?.unwrap_or(def.encap),
    }))
}

fn parse_dns_cfg(val: Option<&JsonValue>) -> Result<Option<PortableDnsConfig>, VaultError> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    if v.as_obj().is_none() {
        return Err(VaultError::validation("'dns' must be an object or null"));
    }
    let cachesize = match opt_u64_field(v, "cachesize")? {
        Some(n) => Some(u32::try_from(n).map_err(|_| VaultError::validation("DNS cachesize out of range"))?),
        None => None,
    };
    let mut hosts = Vec::new();
    if let Some(hval) = v.get("hosts") {
        if !hval.is_null() {
            let harr = hval
                .as_array()
                .ok_or_else(|| VaultError::validation("'dns.hosts' must be an array"))?;
            for item in harr {
                if item.as_obj().is_none() {
                    return Err(VaultError::validation("each DNS host must be an object"));
                }
                hosts.push(PortableDnsHost {
                    domain: req_str_field(item, "domain")?,
                    ip: req_str_field(item, "ip")?,
                });
            }
        }
    }
    Ok(Some(PortableDnsConfig {
        servers: opt_str_array(v, "servers")?,
        cachesize,
        optimistic_cache: opt_bool_field(v, "optimistic_cache")?.unwrap_or(false),
        rebind_protection: opt_bool_field(v, "rebind_protection")?.unwrap_or(true),
        noresolv: opt_bool_field(v, "noresolv")?.unwrap_or(false),
        dnssec: opt_bool_field(v, "dnssec")?.unwrap_or(false),
        hosts,
    }))
}

fn parse_dhcp_leases(val: Option<&JsonValue>) -> Result<Vec<PortableDhcpLease>, VaultError> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v
        .as_array()
        .ok_or_else(|| VaultError::validation("'dhcp_leases' must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if item.as_obj().is_none() {
            return Err(VaultError::validation("each DHCP lease must be an object"));
        }
        let macs: Vec<String> = opt_str_array(item, "macs")?
            .into_iter()
            .map(|m| m.trim().to_ascii_lowercase())
            .collect();
        out.push(PortableDhcpLease {
            name: opt_str_field(item, "name")?.unwrap_or_default(),
            macs,
            ip: req_str_field(item, "ip")?,
            leasetime: opt_str_field(item, "leasetime")?.filter(|s| !s.is_empty()),
        });
    }
    Ok(out)
}

fn parse_port_forwards(val: Option<&JsonValue>) -> Result<Vec<PortablePortForward>, VaultError> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v
        .as_array()
        .ok_or_else(|| VaultError::validation("'port_forwards' must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if item.as_obj().is_none() {
            return Err(VaultError::validation("each port forward must be an object"));
        }
        out.push(PortablePortForward {
            name: req_str_field(item, "name")?,
            proto: req_str_field(item, "proto")?.to_ascii_lowercase(),
            src: opt_str_field(item, "src")?.unwrap_or_else(|| "wan".to_string()),
            src_dport: req_str_field(item, "src_dport")?,
            dest: opt_str_field(item, "dest")?.unwrap_or_else(|| "lan".to_string()),
            dest_ip: req_str_field(item, "dest_ip")?,
            dest_port: opt_str_field(item, "dest_port")?.unwrap_or_default(),
            enabled: opt_bool_field(item, "enabled")?.unwrap_or(true),
        });
    }
    Ok(out)
}

fn parse_proxy_direct(val: Option<&JsonValue>) -> Result<Vec<PortableProxyDirect>, VaultError> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v
        .as_array()
        .ok_or_else(|| VaultError::validation("'proxy_direct' must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if item.as_obj().is_none() {
            return Err(VaultError::validation("each proxy_direct entry must be an object"));
        }
        out.push(PortableProxyDirect {
            app: req_str_field(item, "app")?,
            direct_offload: opt_bool_field(item, "direct_offload")?.unwrap_or(false),
            direct_cidrs_v4: opt_str_array(item, "direct_cidrs_v4")?,
            direct_cidrs_v6: opt_str_array(item, "direct_cidrs_v6")?,
        });
    }
    Ok(out)
}

fn is_valid_uci_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_valid_portable_wan_id(s: &str) -> bool {
    is_valid_uci_ident(s)
        && !matches!(s, "lan" | "loopback" | "wan_bridge" | "zx201_conduit")
        && (s == "wan" || s.starts_with("wan"))
}

fn is_safe_secret_or_text(s: &str, max_len: usize) -> bool {
    s.len() <= max_len && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_safe_label_no_shell(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && !s.bytes().any(|b| {
            b < 0x20
                || b == 0x7f
                || matches!(b, b'`' | b'$' | b';' | b'|' | b'&' | b'<' | b'>' | b'\\')
        })
}

fn is_valid_keepalive(s: &str) -> bool {
    let parts: Vec<&str> = s.split_ascii_whitespace().collect();
    parts.len() == 2 && parts.iter().all(|p| p.parse::<u32>().is_ok())
}

fn is_valid_ipv4_netmask(s: &str) -> bool {
    let Ok(ip) = s.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let bits = u32::from(ip);
    if bits == 0 || bits == u32::MAX {
        return false;
    }
    let inv = !bits;
    inv.checked_add(1).is_some_and(|v| v.is_power_of_two())
}

fn is_valid_rfc1123_hostname(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
}

fn is_valid_domain_name(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 253 {
        return false;
    }
    t.split('.').all(is_valid_rfc1123_hostname)
}

fn is_valid_dnsmasq_server(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 253 {
        return false;
    }
    if t.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(b, b';' | b'|' | b'&' | b'$' | b'`' | b'\'' | b'"' | b'\\' | b'<' | b'>')
    }) {
        return false;
    }
    if let Some(rest) = t.strip_prefix('/') {
        let Some((dom_part, ip_part)) = rest.rsplit_once('/') else {
            return false;
        };
        if !dom_part.is_empty() && !dom_part.split('/').all(is_valid_domain_name) {
            return false;
        }
        if ip_part.is_empty() || ip_part == "#" {
            return true;
        }
        return is_valid_ip_or_ip_port(ip_part);
    }
    is_valid_ip_or_ip_port(t)
}

fn is_valid_ip_or_ip_port(s: &str) -> bool {
    if let Some((ip_s, port_s)) = s.split_once('#') {
        ip_s.parse::<IpAddr>().is_ok() && port_s.parse::<u16>().is_ok_and(|p| p >= 1)
    } else {
        s.parse::<IpAddr>().is_ok()
    }
}

fn is_valid_mac(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 17 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        if i % 3 == 2 {
            if c != b':' {
                return false;
            }
        } else if !c.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_valid_leasetime(s: &str) -> bool {
    let t = s.trim();
    if t == "infinite" {
        return true;
    }
    if t.is_empty() || t.len() > 8 {
        return false;
    }
    let (num, suffix) = match t.as_bytes().last() {
        Some(b's' | b'm' | b'h' | b'd') => (&t[..t.len() - 1], true),
        _ => (t, false),
    };
    let _ = suffix;
    !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) && num.parse::<u32>().is_ok_and(|v| v > 0)
}

fn is_valid_port_spec(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    if let Some((a, b)) = t.split_once('-').or_else(|| t.split_once(':')) {
        let (Ok(lo), Ok(hi)) = (a.parse::<u16>(), b.parse::<u16>()) else {
            return false;
        };
        lo >= 1 && lo <= hi
    } else {
        t.parse::<u16>().is_ok_and(|p| p >= 1)
    }
}

fn is_valid_port_spec_multi(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 128 || t.starts_with(',') || t.ends_with(',') {
        return false;
    }
    let mut count = 0usize;
    for tok in t.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        if tok.is_empty() {
            continue;
        }
        if !is_valid_port_spec(tok) {
            return false;
        }
        count += 1;
    }
    count > 0
}

fn is_valid_nonzero_cidr4(s: &str) -> bool {
    let Some((ip_s, pfx_s)) = s.trim().split_once('/') else {
        return false;
    };
    ip_s.parse::<Ipv4Addr>().is_ok()
        && pfx_s.parse::<u8>().is_ok_and(|p| (1..=32).contains(&p))
}

fn is_valid_nonzero_cidr6(s: &str) -> bool {
    let Some((ip_s, pfx_s)) = s.trim().split_once('/') else {
        return false;
    };
    ip_s.parse::<Ipv6Addr>().is_ok()
        && pfx_s.parse::<u8>().is_ok_and(|p| (1..=128).contains(&p))
}

// ---------------------------------------------------------------------------
// Cross-Board Capability Mapping, Dry-Run Preview & Atomic TX Staging
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainPlanEntry {
    pub domain: &'static str,
    pub status: &'static str, // "apply" | "skipped" | "empty"
    pub reason: Option<String>,
    pub item_count: usize,
    pub details: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VaultImportPlan {
    pub target_board_id: String,
    pub target_has_wifi: bool,
    pub target_supports_panel_led: bool,
    pub target_wan_device: Option<String>,
    pub target_lan_device: Option<String>,
    pub domains: Vec<DomainPlanEntry>,
    pub warnings: Vec<String>,
    pub has_secrets: bool,
    pub is_class_a: bool,
    staged_files: Vec<TxFileChange>,
    reload_hooks: Vec<ReloadHook>,
    touches_panel_led: bool,
    staged_ipsec_enabled: bool,
}

impl VaultImportPlan {
    pub fn domain_status(&self, name: &str) -> Option<&DomainPlanEntry> {
        self.domains.iter().find(|d| d.domain == name)
    }

    pub fn apply_domains(&self) -> Vec<&'static str> {
        self.domains
            .iter()
            .filter(|d| d.status == "apply")
            .map(|d| d.domain)
            .collect()
    }

    pub fn skipped_domains(&self) -> Vec<&'static str> {
        self.domains
            .iter()
            .filter(|d| d.status == "skipped")
            .map(|d| d.domain)
            .collect()
    }

    fn write_plan_json(&self, w: &mut JsonWriter) {
        w.key_obj("target_capabilities");
        w.kv_str("board_id", &self.target_board_id);
        w.kv_bool("has_wifi", self.target_has_wifi);
        w.kv_bool("supports_panel_led", self.target_supports_panel_led);
        match &self.target_wan_device {
            Some(d) => w.kv_str("target_wan_device", d),
            None => w.kv_null("target_wan_device"),
        }
        match &self.target_lan_device {
            Some(d) => w.kv_str("target_lan_device", d),
            None => w.kv_null("target_lan_device"),
        }
        w.end_obj();

        w.key_obj("plan");
        for entry in &self.domains {
            w.key_obj(entry.domain);
            w.kv_str("status", entry.status);
            match &entry.reason {
                Some(r) => w.kv_str("reason", r),
                None => w.kv_null("reason"),
            }
            w.kv_u64("item_count", entry.item_count as u64);
            w.key_arr("details");
            for d in &entry.details {
                w.val_str(d);
            }
            w.end_arr();
            w.end_obj();
        }
        w.end_obj();

        w.key_obj("summary");
        w.key_arr("apply_domains");
        for d in self.apply_domains() {
            w.val_str(d);
        }
        w.end_arr();
        w.key_arr("skipped_domains");
        for d in self.skipped_domains() {
            w.val_str(d);
        }
        w.end_arr();
        w.kv_bool("contains_secrets_redacted", self.has_secrets);
        w.kv_bool("requires_tx_confirm", self.is_class_a);
        w.key_arr("warnings");
        for warn in &self.warnings {
            w.val_str(warn);
        }
        w.end_arr();
        w.end_obj();
    }
}

fn domain_selected(filter: Option<&BTreeSet<String>>, domain: &str) -> bool {
    match filter {
        None => true,
        Some(set) => set.contains(domain),
    }
}

/// Build a zero-write cross-board migration plan + in-memory staged [`TxFileChange`]s
/// tailored to `board` and the target sysroot's real hardware interfaces.
pub fn plan_vault_import(
    bundle: &VaultBundle,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    domain_filter: Option<&BTreeSet<String>>,
) -> Result<VaultImportPlan, VaultError> {
    bundle.validate()?;

    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let mut domains = Vec::new();
    let mut warnings = Vec::new();
    let mut staged_files = Vec::new();
    let mut reload_hooks = Vec::new();
    let mut is_class_a = false;
    let mut touches_panel_led = false;
    let mut staged_ipsec_enabled = false;

    let has_secrets = bundle.wan.iter().any(|w| !w.password.is_empty())
        || bundle
            .wifi
            .as_ref()
            .is_some_and(|w| w.ssids.iter().any(|s| !s.key.is_empty()))
        || bundle
            .ipsec_gw
            .as_ref()
            .is_some_and(|ig| !ig.psk.is_empty());

    // Probe target board's actual WAN / LAN physical interface names from `/etc/config/network`.
    let target_net_pkg = UciPackage::load(root, "network").ok();
    let target_wan_device = target_net_pkg.as_ref().and_then(|pkg| {
        pkg.section_by_name("wan")
            .and_then(|s| s.get("device").or_else(|| s.get("ifname")))
            .map(str::to_string)
    });
    let target_lan_device = target_net_pkg.as_ref().and_then(|pkg| {
        pkg.section_by_name("lan")
            .and_then(|s| s.get("device").or_else(|| s.get("ifname")))
            .map(str::to_string)
    });

    // 1. WAN / PPPoE logical settings (strictly preserving target WAN/LAN devices & MACs!)
    if !domain_selected(domain_filter, "wan") {
        domains.push(DomainPlanEntry {
            domain: "wan",
            status: "skipped",
            reason: Some("filtered_out".to_string()),
            item_count: bundle.wan.len(),
            details: Vec::new(),
        });
    } else if bundle.wan.is_empty() {
        domains.push(DomainPlanEntry {
            domain: "wan",
            status: "empty",
            reason: None,
            item_count: 0,
            details: Vec::new(),
        });
    } else if let Some(mut pkg) = target_net_pkg {
        let mut applied = 0usize;
        let mut details = Vec::new();
        for w in &bundle.wan {
            if pkg.section_by_name(&w.logical_id).is_none() {
                warnings.push(format!(
                    "target board has no interface '{}'; skipped to preserve hardware ports",
                    w.logical_id
                ));
                continue;
            }
            let preserved_dev = pkg
                .get(&w.logical_id, "device")
                .or_else(|| pkg.get(&w.logical_id, "ifname"))
                .unwrap_or("<target-default>")
                .to_string();

            // NEVER touch `device`, `ifname`, `macaddr`, `config device`, or `interface 'lan'`!
            pkg.set(&w.logical_id, "proto", &w.proto);
            match w.proto.as_str() {
                "pppoe" => {
                    if !w.username.is_empty() {
                        pkg.set(&w.logical_id, "username", &w.username);
                    } else {
                        pkg.delete_option(&w.logical_id, "username");
                    }
                    if !w.password.is_empty() {
                        pkg.set(&w.logical_id, "password", &w.password);
                    } else {
                        pkg.delete_option(&w.logical_id, "password");
                    }
                    if !w.service.is_empty() {
                        pkg.set(&w.logical_id, "service", &w.service);
                    } else {
                        pkg.delete_option(&w.logical_id, "service");
                    }
                    if !w.ac.is_empty() {
                        pkg.set(&w.logical_id, "ac", &w.ac);
                    } else {
                        pkg.delete_option(&w.logical_id, "ac");
                    }
                    if let Some(ref ka) = w.keepalive {
                        pkg.set(&w.logical_id, "keepalive", ka);
                    }
                    pkg.delete_option(&w.logical_id, "ipaddr");
                    pkg.delete_option(&w.logical_id, "netmask");
                    pkg.delete_option(&w.logical_id, "gateway");
                }
                "static" => {
                    if let Some(ref ip) = w.ipaddr {
                        pkg.set(&w.logical_id, "ipaddr", ip);
                    }
                    if let Some(ref nm) = w.netmask {
                        pkg.set(&w.logical_id, "netmask", nm);
                    }
                    if let Some(ref gw) = w.gateway {
                        pkg.set(&w.logical_id, "gateway", gw);
                    }
                    for opt in ["username", "password", "service", "ac", "keepalive"] {
                        pkg.delete_option(&w.logical_id, opt);
                    }
                }
                "dhcpv6" => {
                    if let Some(ref ra) = w.reqaddress {
                        pkg.set(&w.logical_id, "reqaddress", ra);
                    }
                    if let Some(ref rp) = w.reqprefix {
                        pkg.set(&w.logical_id, "reqprefix", rp);
                    }
                    for opt in ["username", "password", "service", "ac", "keepalive"] {
                        pkg.delete_option(&w.logical_id, opt);
                    }
                }
                _ => {
                    for opt in [
                        "username", "password", "service", "ac", "keepalive", "ipaddr", "netmask",
                        "gateway",
                    ] {
                        pkg.delete_option(&w.logical_id, opt);
                    }
                }
            }
            if let Some(ref v6) = w.ipv6 {
                pkg.set(&w.logical_id, "ipv6", v6);
            }
            if let Some(pd) = w.peerdns {
                pkg.set(&w.logical_id, "peerdns", if pd { "1" } else { "0" });
            }
            if !w.dns.is_empty() {
                let refs: Vec<&str> = w.dns.iter().map(String::as_str).collect();
                pkg.set_list(&w.logical_id, "dns", &refs);
            } else if w.peerdns == Some(true) {
                pkg.delete_option(&w.logical_id, "dns");
            }
            if let Some(mtu) = w.mtu {
                pkg.set(&w.logical_id, "mtu", &mtu.to_string());
            }
            if let Some(metric) = w.metric {
                pkg.set(&w.logical_id, "metric", &metric.to_string());
            }
            applied += 1;
            details.push(format!(
                "{} (proto={}, preserved_device={}, has_password={})",
                w.logical_id,
                w.proto,
                preserved_dev,
                !w.password.is_empty()
            ));
        }

        if applied > 0 {
            staged_files.push(TxFileChange::uci(
                "network",
                "/etc/config/network",
                pkg.render(),
                0o600,
            ));
            reload_hooks.push(ReloadHook::Network);
            is_class_a = true;
            domains.push(DomainPlanEntry {
                domain: "wan",
                status: "apply",
                reason: None,
                item_count: applied,
                details,
            });
        } else {
            domains.push(DomainPlanEntry {
                domain: "wan",
                status: "skipped",
                reason: Some("no_matching_target_wan_interfaces".to_string()),
                item_count: 0,
                details,
            });
        }
    } else {
        warnings.push("target sysroot has no /etc/config/network; skipped WAN import".to_string());
        domains.push(DomainPlanEntry {
            domain: "wan",
            status: "skipped",
            reason: Some("target_missing_network_uci".to_string()),
            item_count: 0,
            details: Vec::new(),
        });
    }

    // 2. Wi-Fi (cleanly skipped on wired-only boards like F7015TV3 / PT1500 / x86_64!)
    if !domain_selected(domain_filter, "wifi") {
        domains.push(DomainPlanEntry {
            domain: "wifi",
            status: "skipped",
            reason: Some("filtered_out".to_string()),
            item_count: bundle.wifi.as_ref().map_or(0, |w| w.ssids.len()),
            details: Vec::new(),
        });
    } else if let Some(ref wifi) = bundle.wifi {
        if !board.has_wifi {
            warnings.push(format!(
                "target board '{}' is wired-only (has_wifi=false); skipped {} Wi-Fi SSID(s)",
                board.board_id,
                wifi.ssids.len()
            ));
            domains.push(DomainPlanEntry {
                domain: "wifi",
                status: "skipped",
                reason: Some("target_wired_only_no_wifi".to_string()),
                item_count: wifi.ssids.len(),
                details: Vec::new(),
            });
        } else if let Ok(mut pkg) = UciPackage::load(root, "wireless") {
            let radios: Vec<(String, String, bool)> = pkg
                .sections_of_type("wifi-device")
                .into_iter()
                .enumerate()
                .filter_map(|(idx, r)| {
                    let name = r.name()?.to_string();
                    let band = infer_radio_band(r, idx).to_string();
                    let is_eht = r.get("htmode").is_some_and(|h| h.starts_with("EHT"));
                    Some((name, band, is_eht))
                })
                .collect();

            if radios.is_empty() {
                warnings.push(
                    "target /etc/config/wireless has no wifi-device sections; skipped Wi-Fi"
                        .to_string(),
                );
                domains.push(DomainPlanEntry {
                    domain: "wifi",
                    status: "skipped",
                    reason: Some("target_no_wifi_radios".to_string()),
                    item_count: wifi.ssids.len(),
                    details: Vec::new(),
                });
            } else {
                // Apply regulatory country on every target radio without touching path/phy/channel/htmode/macaddr!
                for (rname, _, _) in &radios {
                    pkg.set(rname, "country", &wifi.country);
                }

                // Track existing non-MLO AP wifi-iface slots per target radio so we update in-place
                // preserving target radio bindings without duplicating sections.
                let mut radio_iface_pool: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for (type_idx, sec) in pkg.sections_of_type("wifi-iface").into_iter().enumerate() {
                    if sec.get("mode").unwrap_or("ap") != "ap" {
                        continue;
                    }
                    let is_mlo = is_uci_truthy(sec.get("mlo"))
                        || sec.name() == Some("zte_wifi7_mlo")
                        || sec.get_list("device").len() > 1;
                    if is_mlo {
                        continue;
                    }
                    if let Some(dev) = sec.get("device") {
                        let spec = sec
                            .name()
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("@wifi-iface[{type_idx}]"));
                        radio_iface_pool
                            .entry(dev.to_string())
                            .or_default()
                            .push(spec);
                    }
                }
                let mut used_per_radio: BTreeMap<String, usize> = BTreeMap::new();
                let mut applied_ssids = 0usize;
                let mut details = vec![format!("country={}", wifi.country)];

                for ap in &wifi.ssids {
                    let target_radios: Vec<&(String, String, bool)> = if ap.band == "dual" {
                        radios
                            .iter()
                            .filter(|(_, b, _)| b == "2g" || b == "5g")
                            .collect()
                    } else {
                        radios
                            .iter()
                            .filter(|(_, b, _)| b == &ap.band)
                            .take(1)
                            .collect()
                    };

                    if target_radios.is_empty() {
                        warnings.push(format!(
                            "target board lacks '{}' radio; skipped SSID '{}'",
                            ap.band, ap.ssid
                        ));
                        continue;
                    }

                    for (rname, rband, is_eht) in target_radios {
                        let slot = used_per_radio.entry(rname.clone()).or_insert(0);
                        let spec = if let Some(existing) =
                            radio_iface_pool.get(rname).and_then(|v| v.get(*slot))
                        {
                            existing.clone()
                        } else {
                            let new_idx = pkg.add_unnamed_section("wifi-iface");
                            let s = format!("@wifi-iface[{new_idx}]");
                            pkg.set(&s, "device", rname);
                            pkg.set(&s, "network", "lan");
                            pkg.set(&s, "mode", "ap");
                            s
                        };
                        *slot += 1;

                        pkg.set(&spec, "ssid", &ap.ssid);
                        pkg.set(&spec, "encryption", &ap.encryption);
                        if matches!(ap.encryption.as_str(), "none" | "owe") {
                            pkg.delete_option(&spec, "key");
                        } else {
                            pkg.set(&spec, "key", &ap.key);
                        }
                        pkg.set(&spec, "hidden", if ap.hidden { "1" } else { "0" });
                        pkg.set(&spec, "isolate", if ap.isolate { "1" } else { "0" });
                        pkg.set(&spec, "disabled", if ap.disabled { "1" } else { "0" });
                        pkg.set(&spec, "ieee80211k", if ap.ieee80211k { "1" } else { "0" });
                        if ap.mlo && !*is_eht {
                            warnings.push(format!(
                                "target radio '{rname}' ({rband}) is not EHT; migrated SSID '{}' without MLO",
                                ap.ssid
                            ));
                        }
                        if ap.ieee80211r && !ap.mlo {
                            pkg.set(&spec, "ieee80211r", "1");
                        } else {
                            pkg.delete_option(&spec, "ieee80211r");
                        }
                        // Never allow forbidden legacy option `ieee80211v`.
                        pkg.delete_option(&spec, "ieee80211v");

                        applied_ssids += 1;
                        details.push(format!(
                            "{} -> {} ({}, enc={}, has_key={})",
                            ap.ssid,
                            rname,
                            rband,
                            ap.encryption,
                            !ap.key.is_empty()
                        ));
                    }
                }

                staged_files.push(TxFileChange::uci(
                    "wireless",
                    "/etc/config/wireless",
                    pkg.render(),
                    0o600,
                ));
                reload_hooks.push(ReloadHook::Wireless);
                is_class_a = true;
                domains.push(DomainPlanEntry {
                    domain: "wifi",
                    status: "apply",
                    reason: None,
                    item_count: applied_ssids,
                    details,
                });
            }
        } else {
            warnings.push(
                "target sysroot has no /etc/config/wireless; skipped Wi-Fi import".to_string(),
            );
            domains.push(DomainPlanEntry {
                domain: "wifi",
                status: "skipped",
                reason: Some("target_no_wifi_radios".to_string()),
                item_count: wifi.ssids.len(),
                details: Vec::new(),
            });
        }
    } else {
        domains.push(DomainPlanEntry {
            domain: "wifi",
            status: "empty",
            reason: None,
            item_count: 0,
            details: Vec::new(),
        });
    }

    // 3. IPsec Gateway (including `encap=1`, preserving target's own `wan_iface` if set!)
    if !domain_selected(domain_filter, "ipsec_gw") {
        domains.push(DomainPlanEntry {
            domain: "ipsec_gw",
            status: "skipped",
            reason: Some("filtered_out".to_string()),
            item_count: usize::from(bundle.ipsec_gw.is_some()),
            details: Vec::new(),
        });
    } else if let Some(ref ig) = bundle.ipsec_gw {
        let mut pkg = UciPackage::load_or_empty(root, "ipsec_gw")
            .map_err(|e| VaultError::internal(format!("failed reading target ipsec_gw: {e}")))?;
        let spec = if pkg.section_by_name("main").is_some() {
            "main".to_string()
        } else if let Some(first) = pkg.sections_of_type("ipsec_gw").into_iter().next() {
            first
                .name()
                .map(str::to_string)
                .unwrap_or_else(|| "@ipsec_gw[0]".to_string())
        } else {
            pkg.ensure_named_section("ipsec_gw", "main");
            "main".to_string()
        };

        // Keep target board's existing `wan_iface` (if any), NEVER import source board's `wan_iface`!
        let preserved_wan_iface = pkg
            .get(&spec, "wan_iface")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("")
            .to_string();
        let cfg = ig.to_ipsec_cfg(preserved_wan_iface);
        ferro_ipsec::validate_config(&cfg)
            .map_err(|_| VaultError::validation("invalid IPsec gateway config"))?;

        pkg.set(&spec, "enabled", if cfg.enabled { "1" } else { "0" });
        match cfg.server_v4.as_deref() {
            Some(v4) => {
                pkg.set(&spec, "server_v4", v4);
                pkg.delete_option(&spec, "remote_v4");
            }
            None => {
                pkg.delete_option(&spec, "server_v4");
                pkg.delete_option(&spec, "remote_v4");
            }
        }
        match cfg.server_v6.as_deref() {
            Some(v6) => {
                pkg.set(&spec, "server_v6", v6);
                pkg.delete_option(&spec, "remote_v6");
            }
            None => {
                pkg.delete_option(&spec, "server_v6");
                pkg.delete_option(&spec, "remote_v6");
            }
        }
        if cfg.local_id.is_empty() {
            pkg.delete_option(&spec, "local_id");
        } else {
            pkg.set(&spec, "local_id", &cfg.local_id);
        }
        if cfg.remote_id.is_empty() {
            pkg.delete_option(&spec, "remote_id");
        } else {
            pkg.set(&spec, "remote_id", &cfg.remote_id);
        }
        pkg.set(&spec, "auth_mode", &cfg.auth_mode);
        if cfg.psk.is_empty() {
            pkg.delete_option(&spec, "psk");
        } else {
            pkg.set(&spec, "psk", &cfg.psk);
        }
        pkg.set(&spec, "tunnel_v4", &cfg.tunnel_v4);
        pkg.set(&spec, "tunnel_v6", &cfg.tunnel_v6);
        pkg.set(&spec, "if_id", &cfg.if_id.to_string());
        pkg.set(&spec, "fwmark", &format!("0x{:02x}", cfg.fwmark));
        pkg.set(&spec, "route_table", &cfg.route_table.to_string());
        pkg.set(&spec, "mtu", &cfg.mtu.to_string());
        pkg.set(&spec, "mss", &cfg.mss.to_string());
        pkg.set(&spec, "route_mode", &cfg.route_mode);
        pkg.set(&spec, "dns_mode", &cfg.dns_mode);
        pkg.set(&spec, "cn_dns", &cfg.cn_dns);
        pkg.set(&spec, "overseas_dns", &cfg.overseas_dns.join(" "));
        pkg.set(&spec, "block_dot", if cfg.block_dot { "1" } else { "0" });
        pkg.set(
            &spec,
            "force_overseas_ipv4",
            if cfg.force_overseas_ipv4 { "1" } else { "0" },
        );
        pkg.set(&spec, "encap", if cfg.encap { "1" } else { "0" });
        if cfg.wan_iface.is_empty() {
            pkg.delete_option(&spec, "wan_iface");
            pkg.delete_option(&spec, "wan_dev");
        } else {
            pkg.set(&spec, "wan_iface", &cfg.wan_iface);
            pkg.delete_option(&spec, "wan_dev");
        }

        staged_files.push(TxFileChange::uci(
            "ipsec_gw",
            "/etc/config/ipsec_gw",
            pkg.render(),
            0o600,
        ));
        if cfg.enabled {
            staged_files.push(TxFileChange::file(
                "/etc/ipsec-gw/enabled",
                b"1\n".to_vec(),
                0o644,
            ));
            staged_ipsec_enabled = true;
            is_class_a = true;
        } else {
            staged_files.push(TxFileChange::delete("/etc/ipsec-gw/enabled", None));
        }
        reload_hooks.push(ReloadHook::IpsecGw);

        domains.push(DomainPlanEntry {
            domain: "ipsec_gw",
            status: "apply",
            reason: None,
            item_count: 1,
            details: vec![format!(
                "enabled={}, encap={}, route_mode={}, auth_mode={}, has_psk={}",
                cfg.enabled,
                cfg.encap,
                cfg.route_mode,
                cfg.auth_mode,
                !cfg.psk.is_empty()
            )],
        });
    } else {
        domains.push(DomainPlanEntry {
            domain: "ipsec_gw",
            status: "empty",
            reason: None,
            item_count: 0,
            details: Vec::new(),
        });
    }

    // 4 & 5. DNS Policy + Optimistic Cache & DHCP Static Leases (`/etc/config/dhcp`)
    let want_dns = domain_selected(domain_filter, "dns") && bundle.dns.is_some();
    let want_leases = domain_selected(domain_filter, "dhcp_leases") && !bundle.dhcp_leases.is_empty();
    let mut dhcp_pkg_opt = if want_dns || want_leases {
        Some(
            UciPackage::load_or_empty(root, "dhcp")
                .map_err(|e| VaultError::internal(format!("failed reading target dhcp: {e}")))?,
        )
    } else {
        None
    };

    if !domain_selected(domain_filter, "dns") {
        domains.push(DomainPlanEntry {
            domain: "dns",
            status: "skipped",
            reason: Some("filtered_out".to_string()),
            item_count: usize::from(bundle.dns.is_some()),
            details: Vec::new(),
        });
    } else if let (Some(ref dns), Some(ref mut pkg)) = (&bundle.dns, &mut dhcp_pkg_opt) {
        let dm_spec = if let Some(first) = pkg.sections_of_type("dnsmasq").into_iter().next() {
            first
                .name()
                .map(str::to_string)
                .unwrap_or_else(|| "@dnsmasq[0]".to_string())
        } else {
            let idx = pkg.add_unnamed_section("dnsmasq");
            format!("@dnsmasq[{idx}]")
        };

        if dns.servers.is_empty() {
            pkg.delete_option(&dm_spec, "server");
        } else {
            let refs: Vec<&str> = dns.servers.iter().map(String::as_str).collect();
            pkg.set_list(&dm_spec, "server", &refs);
        }
        if let Some(sz) = dns.cachesize {
            pkg.set(&dm_spec, "cachesize", &sz.to_string());
        }
        pkg.set(
            &dm_spec,
            "optimistic_cache",
            if dns.optimistic_cache { "1" } else { "0" },
        );
        pkg.set(
            &dm_spec,
            "rebind_protection",
            if dns.rebind_protection { "1" } else { "0" },
        );
        pkg.set(&dm_spec, "noresolv", if dns.noresolv { "1" } else { "0" });
        if dns.dnssec {
            pkg.set(&dm_spec, "dnssec", "1");
        } else {
            pkg.delete_option(&dm_spec, "dnssec");
        }

        // Upsert custom `config domain` overrides by domain name.
        for host in &dns.hosts {
            let existing_spec = pkg
                .sections_of_type("domain")
                .into_iter()
                .enumerate()
                .find(|(_, s)| s.get("name").or_else(|| s.name()) == Some(host.domain.as_str()))
                .map(|(i, s)| {
                    s.name()
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("@domain[{i}]"))
                });
            let hspec = match existing_spec {
                Some(s) => s,
                None => {
                    let idx = pkg.add_unnamed_section("domain");
                    format!("@domain[{idx}]")
                }
            };
            pkg.set(&hspec, "name", &host.domain);
            pkg.set(&hspec, "ip", &host.ip);
        }

        domains.push(DomainPlanEntry {
            domain: "dns",
            status: "apply",
            reason: None,
            item_count: dns.servers.len() + dns.hosts.len(),
            details: vec![format!(
                "servers={}, optimistic_cache={}, noresolv={}, hosts={}",
                dns.servers.len(),
                dns.optimistic_cache,
                dns.noresolv,
                dns.hosts.len()
            )],
        });
    } else {
        domains.push(DomainPlanEntry {
            domain: "dns",
            status: "empty",
            reason: None,
            item_count: 0,
            details: Vec::new(),
        });
    }

    if !domain_selected(domain_filter, "dhcp_leases") {
        domains.push(DomainPlanEntry {
            domain: "dhcp_leases",
            status: "skipped",
            reason: Some("filtered_out".to_string()),
            item_count: bundle.dhcp_leases.len(),
            details: Vec::new(),
        });
    } else if !bundle.dhcp_leases.is_empty() {
        if let Some(ref mut pkg) = dhcp_pkg_opt {
            let mut details = Vec::new();
            for lease in &bundle.dhcp_leases {
                let existing_spec = pkg
                    .sections_of_type("host")
                    .into_iter()
                    .enumerate()
                    .find(|(_, s)| {
                        let ip_match = lease.ip != "ignore" && s.get("ip") == Some(lease.ip.as_str());
                        let mac_match = s
                            .get_list("mac")
                            .into_iter()
                            .chain(s.get("mac"))
                            .flat_map(|m| m.split_ascii_whitespace())
                            .any(|m| {
                                let low = m.to_ascii_lowercase();
                                lease.macs.iter().any(|lm| lm == &low)
                            });
                        ip_match || mac_match
                    })
                    .map(|(i, s)| {
                        s.name()
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("@host[{i}]"))
                    });
                let hspec = match existing_spec {
                    Some(s) => s,
                    None => {
                        let idx = pkg.add_unnamed_section("host");
                        format!("@host[{idx}]")
                    }
                };
                if !lease.name.is_empty() {
                    pkg.set(&hspec, "name", &lease.name);
                }
                if lease.macs.len() == 1 {
                    pkg.set(&hspec, "mac", &lease.macs[0]);
                } else {
                    let refs: Vec<&str> = lease.macs.iter().map(String::as_str).collect();
                    pkg.set_list(&hspec, "mac", &refs);
                }
                pkg.set(&hspec, "ip", &lease.ip);
                if let Some(ref lt) = lease.leasetime {
                    pkg.set(&hspec, "leasetime", lt);
                }
                details.push(format!("{} -> {}", lease.macs.join(","), lease.ip));
            }
            domains.push(DomainPlanEntry {
                domain: "dhcp_leases",
                status: "apply",
                reason: None,
                item_count: bundle.dhcp_leases.len(),
                details,
            });
        }
    } else {
        domains.push(DomainPlanEntry {
            domain: "dhcp_leases",
            status: "empty",
            reason: None,
            item_count: 0,
            details: Vec::new(),
        });
    }

    if let Some(pkg) = dhcp_pkg_opt {
        staged_files.push(TxFileChange::uci(
            "dhcp",
            "/etc/config/dhcp",
            pkg.render(),
            0o644,
        ));
        reload_hooks.push(ReloadHook::DhcpDns);
    }

    // 6. Firewall Port Forwards (`/etc/config/firewall`, preserving target zones & DMZ last!)
    if !domain_selected(domain_filter, "port_forwards") {
        domains.push(DomainPlanEntry {
            domain: "port_forwards",
            status: "skipped",
            reason: Some("filtered_out".to_string()),
            item_count: bundle.port_forwards.len(),
            details: Vec::new(),
        });
    } else if bundle.port_forwards.is_empty() {
        domains.push(DomainPlanEntry {
            domain: "port_forwards",
            status: "empty",
            reason: None,
            item_count: 0,
            details: Vec::new(),
        });
    } else {
        let fw_path = resolve_in_sysroot(sysroot, "/etc/config/firewall");
        if let Ok(fw_raw) = fs::read_to_string(&fw_path) {
            let mut doc = UciDoc::parse(&fw_raw);
            let mut details = Vec::new();
            for pf in &bundle.port_forwards {
                let existing_idx = doc.sections.iter().position(|s| {
                    s.stype == "redirect"
                        && !s.name.as_deref().is_some_and(is_dmz_section_name)
                        && !s
                            .get_option("target")
                            .is_some_and(|t| t.eq_ignore_ascii_case("SNAT"))
                        && ((s.get_option("src").unwrap_or("wan") == pf.src
                            && s.get_option("src_dport") == Some(pf.src_dport.as_str())
                            && s.get_option("proto").unwrap_or("tcp udp") == pf.proto)
                            || s.get_option("name") == Some(pf.name.as_str()))
                });
                let sec = match existing_idx {
                    Some(idx) => &mut doc.sections[idx],
                    None => {
                        doc.sections.push(UciDocSection::new_unnamed("redirect"));
                        doc.sections.last_mut().unwrap()
                    }
                };
                sec.set_option("name", &pf.name);
                sec.set_option("target", "DNAT");
                sec.set_option("proto", &pf.proto);
                sec.set_option("src", &pf.src);
                sec.set_option("src_dport", &pf.src_dport);
                sec.set_option("dest", &pf.dest);
                sec.set_option("dest_ip", &pf.dest_ip);
                if !pf.dest_port.is_empty() {
                    sec.set_option("dest_port", &pf.dest_port);
                } else {
                    sec.delete_option("dest_port");
                }
                sec.set_option("enabled", if pf.enabled { "1" } else { "0" });
                details.push(format!(
                    "{}: {}:{} -> {}:{} ({})",
                    pf.name,
                    pf.src,
                    pf.src_dport,
                    pf.dest_ip,
                    if pf.dest_port.is_empty() {
                        &pf.src_dport
                    } else {
                        &pf.dest_port
                    },
                    pf.proto
                ));
            }
            // Keep `ferro_dmz*` sections strictly ordered last (matching `security.rs` invariant).
            let mut non_dmz = Vec::with_capacity(doc.sections.len());
            let mut dmz = Vec::new();
            for sec in doc.sections.drain(..) {
                if sec.stype == "redirect" && sec.name.as_deref().is_some_and(is_dmz_section_name) {
                    dmz.push(sec);
                } else {
                    non_dmz.push(sec);
                }
            }
            non_dmz.extend(dmz);
            doc.sections = non_dmz;

            staged_files.push(TxFileChange::uci(
                "firewall",
                "/etc/config/firewall",
                doc.render(),
                0o644,
            ));
            reload_hooks.push(ReloadHook::Firewall);
            is_class_a = true;
            domains.push(DomainPlanEntry {
                domain: "port_forwards",
                status: "apply",
                reason: None,
                item_count: bundle.port_forwards.len(),
                details,
            });
        } else {
            warnings.push(
                "target sysroot has no /etc/config/firewall; skipped port forwards".to_string(),
            );
            domains.push(DomainPlanEntry {
                domain: "port_forwards",
                status: "skipped",
                reason: Some("target_missing_firewall_uci".to_string()),
                item_count: bundle.port_forwards.len(),
                details: Vec::new(),
            });
        }
    }

    // 7. Proxy Direct CIDRs (`/etc/ferro/proxy-<app>.json`)
    if !domain_selected(domain_filter, "proxy_direct") {
        domains.push(DomainPlanEntry {
            domain: "proxy_direct",
            status: "skipped",
            reason: Some("filtered_out".to_string()),
            item_count: bundle.proxy_direct.len(),
            details: Vec::new(),
        });
    } else if bundle.proxy_direct.is_empty() {
        domains.push(DomainPlanEntry {
            domain: "proxy_direct",
            status: "empty",
            reason: None,
            item_count: 0,
            details: Vec::new(),
        });
    } else {
        let target_is_zx_npu = matches!(
            board.board_id.as_str(),
            "g100s-17n3" | "g100p-17n3-256m" | "g100p-17n6" | "g7715v5" | "g7716v6" | "f7015tv3"
        );
        let mut details = Vec::new();
        let mut total_cidrs = 0usize;
        for px in &bundle.proxy_direct {
            let rel_path = format!("/etc/ferro/proxy-{}.json", px.app);
            let existing = fs::read_to_string(resolve_in_sysroot(sysroot, &rel_path))
                .ok()
                .and_then(|s| parse_json_strict(&s).ok());
            let (def_webui, def_tproxy) = match px.app.as_str() {
                "sing-box" => (9090u64, 7895u64),
                "xray-core" => (0u64, 12345u64),
                _ => (9090u64, 7893u64),
            };
            let enabled = existing
                .as_ref()
                .and_then(|v| v.get_bool("enabled"))
                .unwrap_or(false);
            let mode = existing
                .as_ref()
                .and_then(|v| v.get_str("mode"))
                .filter(|m| matches!(*m, "tproxy" | "tun" | "mixed"))
                .unwrap_or("tproxy");
            let webui_port = existing
                .as_ref()
                .and_then(|v| v.get_u64("webui_port"))
                .unwrap_or(def_webui);
            let tproxy_port = existing
                .as_ref()
                .and_then(|v| v.get_u64("tproxy_port"))
                .unwrap_or(def_tproxy);
            let npu_offload = existing
                .as_ref()
                .and_then(|v| v.get_bool("npu_offload"))
                .unwrap_or(target_is_zx_npu);
            let fakeip4 = existing
                .as_ref()
                .and_then(|v| v.get_str("fakeip4"))
                .map(str::to_string);
            let fakeip6 = existing
                .as_ref()
                .and_then(|v| v.get_str("fakeip6"))
                .map(str::to_string);
            let sub_url = existing
                .as_ref()
                .and_then(|v| v.get_str("sub_url"))
                .map(str::to_string);
            let sub_updated_at = existing
                .as_ref()
                .and_then(|v| v.get_u64("sub_updated_at"))
                .unwrap_or(0);

            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            w.kv_bool("enabled", enabled);
            w.kv_str("mode", mode);
            w.kv_u64("webui_port", webui_port);
            w.kv_u64("tproxy_port", tproxy_port);
            w.kv_bool("npu_offload", npu_offload);
            w.kv_bool("direct_offload", px.direct_offload);
            w.key_arr("direct_cidrs_v4");
            for c in &px.direct_cidrs_v4 {
                w.val_str(c);
            }
            w.end_arr();
            w.key_arr("direct_cidrs_v6");
            for c in &px.direct_cidrs_v6 {
                w.val_str(c);
            }
            w.end_arr();
            if let Some(ref f4) = fakeip4 {
                w.kv_str("fakeip4", f4);
            }
            if let Some(ref f6) = fakeip6 {
                w.kv_str("fakeip6", f6);
            }
            if let Some(ref u) = sub_url {
                if !u.is_empty() {
                    w.kv_str("sub_url", u);
                }
            }
            if sub_updated_at > 0 {
                w.kv_u64("sub_updated_at", sub_updated_at);
            }
            w.end_obj();

            staged_files.push(TxFileChange::file(
                rel_path,
                w.into_string().into_bytes(),
                0o600,
            ));
            if enabled {
                if let Ok(hook) = ReloadHook::proxy(&px.app) {
                    reload_hooks.push(hook);
                }
            }
            let cnt = px.direct_cidrs_v4.len() + px.direct_cidrs_v6.len();
            total_cidrs += cnt;
            details.push(format!(
                "{}: direct_offload={}, v4={}, v6={}",
                px.app,
                px.direct_offload,
                px.direct_cidrs_v4.len(),
                px.direct_cidrs_v6.len()
            ));
        }
        domains.push(DomainPlanEntry {
            domain: "proxy_direct",
            status: "apply",
            reason: None,
            item_count: total_cidrs,
            details,
        });
    }

    // 8. Panel LED Preference (`/etc/config/system`, skipped on boards without panel LED)
    if !domain_selected(domain_filter, "panel_led") {
        domains.push(DomainPlanEntry {
            domain: "panel_led",
            status: "skipped",
            reason: Some("filtered_out".to_string()),
            item_count: usize::from(bundle.panel_led.is_some()),
            details: Vec::new(),
        });
    } else if let Some(led_enabled) = bundle.panel_led {
        if !board.panel_led_supported {
            warnings.push(format!(
                "target board '{}' does not support FerroOS panel LED control; skipped panel_led",
                board.board_id
            ));
            domains.push(DomainPlanEntry {
                domain: "panel_led",
                status: "skipped",
                reason: Some("target_board_no_panel_led".to_string()),
                item_count: 1,
                details: Vec::new(),
            });
        } else if let Ok(mut pkg) = UciPackage::load(root, "system") {
            let sys_count = pkg.sections_of_type("system").len();
            if sys_count > 0 {
                pkg.set("@system[-1]", "leds_off", if led_enabled { "0" } else { "1" });
                staged_files.push(TxFileChange::uci(
                    "system",
                    "/etc/config/system",
                    pkg.render(),
                    0o600,
                ));
                touches_panel_led = true;
                domains.push(DomainPlanEntry {
                    domain: "panel_led",
                    status: "apply",
                    reason: None,
                    item_count: 1,
                    details: vec![format!("led_enabled={led_enabled}")],
                });
            } else {
                domains.push(DomainPlanEntry {
                    domain: "panel_led",
                    status: "skipped",
                    reason: Some("target_missing_system_section".to_string()),
                    item_count: 0,
                    details: Vec::new(),
                });
            }
        } else {
            domains.push(DomainPlanEntry {
                domain: "panel_led",
                status: "skipped",
                reason: Some("target_missing_system_uci".to_string()),
                item_count: 0,
                details: Vec::new(),
            });
        }
    } else {
        domains.push(DomainPlanEntry {
            domain: "panel_led",
            status: "empty",
            reason: None,
            item_count: 0,
            details: Vec::new(),
        });
    }

    Ok(VaultImportPlan {
        target_board_id: board.board_id.clone(),
        target_has_wifi: board.has_wifi,
        target_supports_panel_led: board.panel_led_supported,
        target_wan_device,
        target_lan_device,
        domains,
        warnings,
        has_secrets,
        is_class_a,
        staged_files,
        reload_hooks,
        touches_panel_led,
        staged_ipsec_enabled,
    })
}

fn validate_staged_vault_files(
    files: &[TxFileChange],
    sysroot: Option<&Path>,
    staged_ipsec_enabled: bool,
) -> Result<(), TxError> {
    let has_suffix = |suffix: &str| {
        files
            .iter()
            .any(|f| f.path.to_string_lossy().ends_with(suffix))
    };

    if has_suffix("/etc/config/network") {
        validate_network_uci(files, sysroot)?;
    }
    if has_suffix("/etc/config/wireless") {
        validate_wireless_uci(files)?;
    }
    if has_suffix("/etc/config/ipsec_gw") || has_suffix("/etc/ipsec-gw/enabled") {
        validate_ipsec_uci(files, sysroot)?;
    }
    if has_suffix("/etc/config/dhcp") {
        validate_dhcp_uci(files, sysroot)?;
    }
    if has_suffix("/etc/config/firewall") {
        validate_firewall_uci(files, sysroot)?;
    }

    if staged_ipsec_enabled {
        for app in PROXY_APPS {
            let rel = format!("/etc/ferro/proxy-{app}.json");
            let staged_opt = files
                .iter()
                .find(|f| f.path.to_string_lossy().ends_with(&rel))
                .and_then(|f| f.content.as_deref())
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(str::to_string);
            let raw_opt = staged_opt
                .or_else(|| fs::read_to_string(resolve_in_sysroot(sysroot, &rel)).ok());
            if let Some(text) = raw_opt {
                if let Ok(v) = parse_json_strict(&text) {
                    let en = v.get_bool("enabled").unwrap_or(false);
                    let mode = v.get_str("mode").unwrap_or("");
                    if en && mode.eq_ignore_ascii_case("tproxy") {
                        return Err(TxError::conflict(
                            "PROXY_IPSEC_CONFLICT",
                            format!(
                                "cannot enable IPsec gateway while TPROXY proxy '{app}' is enabled"
                            ),
                        ));
                    }
                }
            }
        }
    }

    let proxy_files: Vec<TxFileChange> = files
        .iter()
        .filter(|f| {
            let s = f.path.to_string_lossy();
            s.contains("/etc/ferro/proxy-") && s.ends_with(".json")
        })
        .cloned()
        .collect();
    if !proxy_files.is_empty() {
        validate_proxy_bundle(&proxy_files, sysroot)?;
    }

    Ok(())
}

/// Commit a validated [`VaultImportPlan`] atomically via FerroOS's existing TX + rollback engine.
pub fn commit_vault_import(
    plan: &VaultImportPlan,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> Result<(bool, Option<TxCommitResult>), VaultError> {
    if board.nand_read_only_guard {
        return Err(VaultError::forbidden(
            "NAND_READ_ONLY_GUARD",
            "target board has NAND read-only guard active; vault import refused",
        ));
    }
    if plan.staged_files.is_empty() {
        return Ok((false, None));
    }

    let _guard = VAULT_IMPORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let live = is_live_openwrt_sysroot(sysroot);

    let mut tx_bundle = TxBundle::new("ferro_vault_import")
        .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });
    for change in &plan.staged_files {
        tx_bundle = tx_bundle.with_file(change.clone());
    }
    for hook in &plan.reload_hooks {
        tx_bundle = tx_bundle.with_hook(hook.clone());
    }

    let hooks_for_reload = plan.reload_hooks.clone();
    let touches_led = plan.touches_panel_led;
    let staged_ipsec_enabled = plan.staged_ipsec_enabled;

    let validator = |files: &[TxFileChange]| -> Result<(), TxError> {
        validate_staged_vault_files(files, sysroot, staged_ipsec_enabled)
    };

    let reload_fn = || -> Result<(), String> {
        if !live {
            return Ok(());
        }
        let (_hooks_run, err_opt) = execute_reload_hooks_list(sysroot, &hooks_for_reload, None);
        if let Some(err) = err_opt {
            return Err(err);
        }
        if touches_led && Path::new("/etc/init.d/ferro-led").is_file() {
            let status = std::process::Command::new("/etc/init.d/ferro-led")
                .arg("start")
                .env_remove("LD_PRELOAD")
                .status()
                .map_err(|e| format!("ferro-led reload failed: {e}"))?;
            if !status.success() {
                return Err(format!("ferro-led exited with {status}"));
            }
        }
        Ok(())
    };

    if plan.is_class_a {
        let tx_res = commit_timed_tx(sysroot, &tx_bundle, validator, reload_fn)?;
        Ok((live, Some(tx_res)))
    } else {
        apply_sync_bundle(sysroot, &tx_bundle, validator, reload_fn)?;
        Ok((live, None))
    }
}

// ---------------------------------------------------------------------------
// HTTP Handlers (`POST /api/system/vault/{export,preview,import}`)
// ---------------------------------------------------------------------------

struct IncomingVaultRequest {
    blob: Vec<u8>,
    passphrase: String,
    domains_filter: Option<BTreeSet<String>>,
}

fn parse_incoming_vault_request(req: &HttpRequest) -> Result<IncomingVaultRequest, VaultError> {
    if req.body.is_empty() {
        return Err(VaultError::validation("empty vault request body"));
    }

    // Mode B: Raw binary `.ferro` payload with `X-Ferro-Vault-Passphrase` header.
    let is_raw_binary = req.body.starts_with(VAULT_MAGIC)
        || req
            .header("content-type")
            .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/octet-stream"));
    if is_raw_binary {
        let passphrase = req
            .header("x-ferro-vault-passphrase")
            .unwrap_or("")
            .to_string();
        if passphrase.is_empty() {
            return Err(VaultError::auth_failed());
        }
        return Ok(IncomingVaultRequest {
            blob: req.body.clone(),
            passphrase,
            domains_filter: None,
        });
    }

    // Mode A: JSON body `{ "passphrase": "...", "vault_b64": "...", "domains": [...] }`.
    let body_str = std::str::from_utf8(&req.body)
        .map_err(|_| VaultError::invalid_format("request body must be valid UTF-8 JSON or .ferro binary"))?;
    let root = parse_json_strict(body_str)
        .map_err(|e| VaultError::validation(format!("invalid JSON body: {e}")))?;
    if root.as_obj().is_none() {
        return Err(VaultError::validation("request body must be a JSON object"));
    }
    let passphrase = req_str_field(&root, "passphrase")?;
    let vault_b64 = req_str_field(&root, "vault_b64")?;
    let blob = base64_decode(&vault_b64)?;

    let domains_filter = match root.get("domains") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Array(arr)) => {
            const VALID_DOMAINS: &[&str] = &[
                "wan",
                "wifi",
                "ipsec_gw",
                "dns",
                "dhcp_leases",
                "port_forwards",
                "proxy_direct",
                "panel_led",
            ];
            let mut set = BTreeSet::new();
            for item in arr {
                let d = item
                    .as_str()
                    .ok_or_else(|| VaultError::validation("'domains' entries must be strings"))?;
                if !VALID_DOMAINS.contains(&d) {
                    return Err(VaultError::validation(format!(
                        "unknown vault domain '{d}'"
                    )));
                }
                set.insert(d.to_string());
            }
            Some(set)
        }
        Some(_) => {
            return Err(VaultError::validation(
                "'domains' must be an array of domain names",
            ));
        }
    };

    Ok(IncomingVaultRequest {
        blob,
        passphrase,
        domains_filter,
    })
}

/// `POST /api/system/vault/export`
///
/// Extracts ONLY portable logical settings, encrypts them into a `FERROVAULT1` binary container
/// using the caller-supplied passphrase, and returns either raw `.ferro` bytes (default) or
/// a JSON envelope (`"format":"json"` or `?format=json`).
pub fn handle_vault_export(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "request body must be valid UTF-8 JSON",
                request_id,
            );
        }
    };
    let root = match parse_json_strict(body_str) {
        Ok(v) if v.as_obj().is_some() => v,
        _ => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "request body must be a valid JSON object containing 'passphrase'",
                request_id,
            );
        }
    };

    let passphrase = match req_str_field(&root, "passphrase") {
        Ok(p) => p,
        Err(e) => return e.to_http_response(request_id),
    };
    if let Err(e) = validate_export_passphrase(&passphrase) {
        return e.to_http_response(request_id);
    }

    let want_json = req.query_param("format") == Some("json")
        || root
            .get_str("format")
            .is_some_and(|f| f.eq_ignore_ascii_case("json"));

    let bundle = VaultBundle::extract_from_sysroot(sysroot);
    let mut plaintext = bundle.to_json_string().into_bytes();
    let encrypted = match encrypt_vault_bytes(&plaintext, &passphrase, DEFAULT_KDF_ITERATIONS) {
        Ok(b) => b,
        Err(e) => {
            zeroize_bytes(&mut plaintext);
            return e.to_http_response(request_id);
        }
    };
    zeroize_bytes(&mut plaintext);

    let vault_sha256 = sha256_hex(&encrypted);
    if !want_json {
        return HttpResponse::binary_with_type(200, "application/octet-stream", encrypted)
            .with_header(
                "Content-Disposition",
                "attachment; filename=\"ferroos-config.ferro\"",
            )
            .with_header("X-Ferro-Vault-Schema", VAULT_SCHEMA_ID)
            .with_header("X-Ferro-Vault-Sha256", vault_sha256)
            .with_header("X-Request-Id", request_id);
    }

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: ExecutionStage::Observed,
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: format!(
            "exported encrypted FERROVAULT1 portable config snapshot ({} bytes)",
            encrypted.len()
        ),
    };

    let mut w = JsonWriter::with_capacity(1024 + encrypted.len() * 2);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_str("magic", "FERROVAULT1");
    w.kv_u64("format_version", VAULT_FORMAT_VERSION as u64);
    w.kv_str("schema", VAULT_SCHEMA_ID);
    w.kv_u64("size_bytes", encrypted.len() as u64);
    w.kv_str("sha256", &vault_sha256);
    w.kv_str("vault_b64", &base64_encode(&encrypted));
    w.key_obj("exported_counts");
    w.kv_u64("wan", bundle.wan.len() as u64);
    w.kv_u64("wifi_ssids", bundle.wifi.as_ref().map_or(0, |x| x.ssids.len()) as u64);
    w.kv_bool("ipsec_gw", bundle.ipsec_gw.is_some());
    w.kv_bool("dns", bundle.dns.is_some());
    w.kv_u64("dhcp_leases", bundle.dhcp_leases.len() as u64);
    w.kv_u64("port_forwards", bundle.port_forwards.len() as u64);
    w.kv_u64("proxy_direct", bundle.proxy_direct.len() as u64);
    w.kv_bool("panel_led", bundle.panel_led.is_some());
    w.end_obj();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string()).with_header("X-Request-Id", request_id)
}

fn decrypt_and_parse_bundle(
    blob: &[u8],
    passphrase: &str,
) -> Result<(VaultBundle, VaultHeaderInfo, String), VaultError> {
    let (mut plaintext, hdr) = decrypt_vault_bytes(blob, passphrase)?;
    let payload_sha256 = sha256_hex(&plaintext);
    let parsed = match std::str::from_utf8(&plaintext) {
        Ok(s) => VaultBundle::from_json_str(s),
        Err(_) => Err(VaultError::validation(
            "decrypted vault payload is not valid UTF-8",
        )),
    };
    zeroize_bytes(&mut plaintext);
    let bundle = parsed?;
    Ok((bundle, hdr, payload_sha256))
}

/// `POST /api/system/vault/preview`
///
/// Read-only dry-run: authenticates, decrypts, strictly validates, and computes the exact
/// cross-board mapping plan against the target board's [`BoardCapabilities`] with zero disk
/// writes and strict secret redaction.
pub fn handle_vault_preview(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let incoming = match parse_incoming_vault_request(req) {
        Ok(v) => v,
        Err(e) => return e.to_http_response(request_id),
    };
    let (bundle, hdr, payload_sha256) =
        match decrypt_and_parse_bundle(&incoming.blob, &incoming.passphrase) {
            Ok(v) => v,
            Err(e) => return e.to_http_response(request_id),
        };
    let plan = match plan_vault_import(
        &bundle,
        sysroot,
        board,
        incoming.domains_filter.as_ref(),
    ) {
        Ok(p) => p,
        Err(e) => return e.to_http_response(request_id),
    };

    let receipt = Receipt5D {
        config_saved: false,
        runtime_applied: false,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: ExecutionStage::Observed,
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: format!(
            "dry-run preview verified FERROVAULT1 ({} apply, {} skipped)",
            plan.apply_domains().len(),
            plan.skipped_domains().len()
        ),
    };

    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("preview", true);
    w.key_obj("vault");
    w.kv_str("magic", "FERROVAULT1");
    w.kv_u64("format_version", hdr.format_version as u64);
    w.kv_str("schema", VAULT_SCHEMA_ID);
    w.kv_u64("kdf_iterations", hdr.iterations as u64);
    w.kv_u64("exported_at_sec", bundle.exported_at_sec);
    w.kv_str("payload_sha256", &payload_sha256);
    w.end_obj();
    plan.write_plan_json(&mut w);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string()).with_header("X-Request-Id", request_id)
}

/// `POST /api/system/vault/import`
///
/// Authenticates, decrypts, validates against injection, maps logical settings cleanly onto
/// target [`BoardCapabilities`], and commits via FerroOS's atomic TX + rollback system.
pub fn handle_vault_import(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    if board.nand_read_only_guard {
        return HttpResponse::error_json_reason(
            403,
            "NAND_READ_ONLY_GUARD",
            "target board has NAND read-only guard active; vault import refused",
            request_id,
            "heyang_nand_read_only",
        );
    }

    let incoming = match parse_incoming_vault_request(req) {
        Ok(v) => v,
        Err(e) => return e.to_http_response(request_id),
    };
    let (bundle, hdr, payload_sha256) =
        match decrypt_and_parse_bundle(&incoming.blob, &incoming.passphrase) {
            Ok(v) => v,
            Err(e) => return e.to_http_response(request_id),
        };
    let plan = match plan_vault_import(
        &bundle,
        sysroot,
        board,
        incoming.domains_filter.as_ref(),
    ) {
        Ok(p) => p,
        Err(e) => return e.to_http_response(request_id),
    };

    let (applied_live, tx_commit) = match commit_vault_import(&plan, sysroot, board) {
        Ok(res) => res,
        Err(e) => return e.to_http_response(request_id),
    };

    let receipt = Receipt5D {
        config_saved: !plan.staged_files.is_empty(),
        runtime_applied: applied_live,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: if tx_commit.is_some() {
            ExecutionStage::Accepted
        } else {
            ExecutionStage::Observed
        },
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: format!(
            "imported FERROVAULT1 snapshot onto '{}' ({} applied, {} skipped)",
            board.board_id,
            plan.apply_domains().len(),
            plan.skipped_domains().len()
        ),
    };

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("imported", !plan.staged_files.is_empty());
    w.kv_bool("applied_live", applied_live);
    w.key_obj("vault");
    w.kv_str("magic", "FERROVAULT1");
    w.kv_u64("format_version", hdr.format_version as u64);
    w.kv_str("schema", VAULT_SCHEMA_ID);
    w.kv_str("payload_sha256", &payload_sha256);
    w.end_obj();
    plan.write_plan_json(&mut w);
    if let Some(ref tx) = tx_commit {
        tx.to_json_fields(&mut w);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string()).with_header("X-Request-Id", request_id)
}

// ---------------------------------------------------------------------------
// Comprehensive Offline Unit & Cross-Board Migration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthConfig;
    use crate::crypto::bytes_to_hex;
    use crate::http::extract_json_string;
    use crate::infra::tx::{confirm_tx, rollback_tx};
    use crate::server::{ApidConfig, ApidServer};
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_sysroot(tag: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!("/tmp/fv_{}_{}_{}", std::process::id(), tag, id));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_rel(root: &Path, rel: &str, content: &str) {
        let p = root.join(rel.trim_start_matches('/'));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    /// Build a rich G100S-17N3 source router sysroot containing ALL 8 logical domains PLUS
    /// dense hardware-bound artifacts (MACs, PCIe path, phy*, mt7996e, mtd/caldata, board_name,
    /// lan5, pon, wan_iface) to verify strict stripping and secret preservation.
    fn populate_g100s_source_sysroot(root: &Path) {
        write_rel(
            root,
            "/proc/device-tree/compatible",
            "zte,g100s-17n3\0zte,zx279133\0",
        );
        write_rel(root, "/tmp/sysinfo/board_name", "zte,g100s-17n3\n");
        write_rel(
            root,
            "/proc/mtd",
            "dev: size erasesize name\nmtd3: 00400000 00040000 \"wlan\"\nmtd4: 01000000 00040000 \"kernel\"\n",
        );
        write_rel(
            root,
            "/etc/modules.d/mt7996e",
            "mt7996e wed_enable=1 caldata_mtd=mtd3\n",
        );

        write_rel(
            root,
            "/etc/config/network",
            r#"config interface 'loopback'
	option device 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'

config globals 'globals'
	option sfp_combo 'sfp'

config device
	option name 'br-lan'
	option type 'bridge'
	option macaddr 'aa:bb:cc:dd:ee:01'
	list ports 'lan1'
	list ports 'lan2'
	list ports 'lan3'
	list ports 'lan4'
	list ports 'lan5'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.10.1'
	option netmask '255.255.255.0'

config interface 'wan'
	option device 'pon'
	option proto 'pppoe'
	option username 'fiber_user@isp.net'
	option password 'SuperSecretPPPoE#2026!'
	option service 'ISP-FTTH'
	option mtu '1492'
	option keepalive '5 5'
	option ipv6 'auto'
	option peerdns '0'
	list dns '223.5.5.5'
	list dns '119.29.29.29'
	option macaddr 'aa:bb:cc:dd:ee:02'

config interface 'wan6'
	option device '@wan'
	option proto 'dhcpv6'
	option reqaddress 'try'
	option reqprefix 'auto'
"#,
        );

        write_rel(
            root,
            "/etc/config/wireless",
            r#"config wifi-device 'radio0'
	option type 'mac80211'
	option path 'platform/soc/18000000.wmac'
	option phy 'phy0'
	option band '2g'
	option channel '6'
	option htmode 'EHT40'
	option country 'US'
	option macaddr 'aa:bb:cc:dd:ee:10'

config wifi-iface 'default_radio0'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ifname 'phy0.0-ap0'
	option ssid 'FerroHome-2G'
	option encryption 'sae-mixed'
	option key 'WifiPass2G!Secret88'
	option macaddr 'aa:bb:cc:dd:ee:11'
	option ieee80211k '1'
	option ieee80211r '1'

config wifi-device 'radio1'
	option type 'mac80211'
	option path 'platform/soc/18000000.wmac+1'
	option phy 'phy0'
	option band '5g'
	option channel '36'
	option htmode 'EHT160'
	option country 'US'
	option macaddr 'aa:bb:cc:dd:ee:12'

config wifi-iface 'default_radio1'
	option device 'radio1'
	option network 'lan'
	option mode 'ap'
	option ifname 'phy0.1-ap0'
	option ssid 'FerroHome-5G'
	option encryption 'sae'
	option key 'WifiPass5G!Ultra99'
	option hidden '1'
	option isolate '0'
	option ieee80211k '1'
"#,
        );

        write_rel(
            root,
            "/etc/config/ipsec_gw",
            r#"config ipsec_gw 'main'
	option enabled '1'
	option server_v4 '198.51.100.10'
	option local_id 'gw-home@ferro.local'
	option remote_id 'vps-edge@ferro.local'
	option auth_mode 'psk'
	option psk 'IpsecTopSecretPsk#998877'
	option tunnel_v4 '10.250.0.2/30'
	option tunnel_v6 'fd25::2/126'
	option if_id '42'
	option fwmark '0x42'
	option route_table '42'
	option mtu '1408'
	option mss '1348'
	option route_mode 'split'
	option dns_mode 'compact'
	option cn_dns '223.5.5.5'
	option overseas_dns '1.1.1.1 8.8.8.8'
	option block_dot '1'
	option force_overseas_ipv4 '1'
	option encap '1'
	option wan_iface 'pon'
"#,
        );
        write_rel(root, "/etc/ipsec-gw/enabled", "1\n");

        write_rel(
            root,
            "/etc/config/dhcp",
            r#"config dnsmasq
	option domainneeded '1'
	option local '/lan/'
	option domain 'lan'
	option leasefile '/tmp/dhcp.leases'
	option cachesize '2000'
	option optimistic_cache '1'
	option rebind_protection '1'
	option noresolv '1'
	list server '223.5.5.5'
	list server '119.29.29.29'

config dhcp 'lan'
	option interface 'lan'
	option start '100'
	option limit '150'
	option leasetime '12h'

config domain
	option name 'nas.lan'
	option ip '192.168.10.20'

config host
	option name 'truenas'
	option mac '00:11:22:33:44:55'
	option ip '192.168.10.20'
	option leasetime 'infinite'

config host
	option name 'workstation'
	option mac '00:11:22:33:44:66'
	option ip '192.168.10.30'
	option leasetime '24h'
"#,
        );

        write_rel(
            root,
            "/etc/config/firewall",
            r#"config defaults
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'REJECT'

config zone
	option name 'lan'
	list network 'lan'
	option input 'ACCEPT'
	option output 'ACCEPT'
	option forward 'ACCEPT'

config zone
	option name 'wan'
	list network 'wan'
	list network 'wan6'
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'REJECT'
	option masq '1'

config redirect 'pf_plex'
	option name 'Plex-Server'
	option target 'DNAT'
	option proto 'tcp'
	option src 'wan'
	option src_dport '32400'
	option dest 'lan'
	option dest_ip '192.168.10.20'
	option dest_port '32400'
	option enabled '1'

config redirect 'pf_wg'
	option name 'WireGuard-Home'
	option target 'DNAT'
	option proto 'udp'
	option src 'wan'
	option src_dport '51820'
	option dest 'lan'
	option dest_ip '192.168.10.30'
	option dest_port '51820'
	option enabled '1'
"#,
        );

        write_rel(
            root,
            "/etc/ferro/proxy-mihomo.json",
            r#"{"enabled":false,"mode":"tproxy","webui_port":9090,"tproxy_port":7893,"npu_offload":true,"direct_offload":true,"direct_cidrs_v4":["1.2.4.0/24","223.5.5.0/24"],"direct_cidrs_v6":["2400:3200::/32"]}"#,
        );

        write_rel(
            root,
            "/etc/config/system",
            r#"config system
	option hostname 'FerroG100S'
	option timezone 'CST-8'
	option zonename 'Asia/Shanghai'
	option leds_off '1'

config led 'led_pon'
	option name 'PON'
	option sysfs 'green:pon'
	option trigger 'netdev'
	option dev 'pon'
"#,
        );
    }

    /// Build a simulated wired-only `F7015TV3` target sysroot (NO Wi-Fi radio, 4 wired LAN ports).
    fn populate_f7015tv3_target_sysroot(root: &Path) {
        write_rel(
            root,
            "/proc/device-tree/compatible",
            "zte,f7015tv3\0zte,zxhn-f7015tv3\0zte,zx279133\0",
        );
        write_rel(root, "/tmp/sysinfo/board_name", "zte,f7015tv3\n");
        write_rel(
            root,
            "/etc/config/network",
            r#"config interface 'loopback'
	option device 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'

config device
	option name 'br-lan'
	option type 'bridge'
	option macaddr 'f7:01:57:00:00:01'
	list ports 'lan1'
	list ports 'lan2'
	list ports 'lan3'
	list ports 'lan4'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.10.1'
	option netmask '255.255.255.0'

config interface 'wan'
	option device 'pon'
	option proto 'dhcp'
	option macaddr 'f7:01:57:00:00:02'

config interface 'wan6'
	option device '@wan'
	option proto 'dhcpv6'
"#,
        );
        write_rel(
            root,
            "/etc/config/dhcp",
            r#"config dnsmasq
	option domainneeded '1'
	option local '/lan/'
	option domain 'lan'
	option leasefile '/tmp/dhcp.leases'

config dhcp 'lan'
	option interface 'lan'
	option start '100'
	option limit '150'
	option leasetime '12h'
"#,
        );
        write_rel(
            root,
            "/etc/config/firewall",
            r#"config defaults
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'REJECT'

config zone
	option name 'lan'
	list network 'lan'
	option input 'ACCEPT'
	option output 'ACCEPT'
	option forward 'ACCEPT'

config zone
	option name 'wan'
	list network 'wan'
	list network 'wan6'
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'REJECT'
	option masq '1'
"#,
        );
        write_rel(
            root,
            "/etc/config/system",
            r#"config system
	option hostname 'F7015TV3-Fresh'
	option timezone 'CST-8'
"#,
        );
    }

    /// Build a simulated generic `x86_64` soft-router sysroot (`eth0` LAN bridge, `eth1` WAN, NO Wi-Fi).
    fn populate_x86_64_target_sysroot(root: &Path) {
        write_rel(root, "/tmp/sysinfo/board_name", "qemu-standard-pc-q35\n");
        write_rel(
            root,
            "/etc/openwrt_release",
            "DISTRIB_ID='FerroOS'\nDISTRIB_TARGET='x86/64'\nDISTRIB_ARCH='x86_64'\n",
        );
        write_rel(
            root,
            "/etc/config/network",
            r#"config interface 'loopback'
	option device 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'

config device
	option name 'br-lan'
	option type 'bridge'
	option macaddr '52:54:00:aa:bb:01'
	list ports 'eth0'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.10.1'
	option netmask '255.255.255.0'

config interface 'wan'
	option device 'eth1'
	option proto 'dhcp'
	option macaddr '52:54:00:aa:bb:02'

config interface 'wan6'
	option device '@wan'
	option proto 'dhcpv6'
"#,
        );
        write_rel(
            root,
            "/etc/config/dhcp",
            r#"config dnsmasq
	option domainneeded '1'
	option local '/lan/'
	option domain 'lan'
	option leasefile '/tmp/dhcp.leases'

config dhcp 'lan'
	option interface 'lan'
	option start '100'
	option limit '150'
	option leasetime '12h'
"#,
        );
        write_rel(
            root,
            "/etc/config/firewall",
            r#"config defaults
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'REJECT'

config zone
	option name 'lan'
	list network 'lan'
	option input 'ACCEPT'
	option output 'ACCEPT'
	option forward 'ACCEPT'

config zone
	option name 'wan'
	list network 'wan'
	list network 'wan6'
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'REJECT'
	option masq '1'
"#,
        );
        write_rel(
            root,
            "/etc/config/system",
            r#"config system
	option hostname 'FerroX86'
"#,
        );
    }

    /// Build a simulated Wi-Fi 7 `G7715V5` (QCN9224) target sysroot with distinct PCIe paths & MACs.
    fn populate_g7715v5_target_sysroot(root: &Path) {
        write_rel(
            root,
            "/proc/device-tree/compatible",
            "zte,g7715v5\0zte,zxhn-g7715v5\0zte,zx279133\0",
        );
        write_rel(
            root,
            "/etc/config/network",
            r#"config interface 'loopback'
	option device 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'

config device
	option name 'br-lan'
	option type 'bridge'
	option macaddr '77:15:55:00:00:01'
	list ports 'lan1'
	list ports 'lan4'
	list ports 'lan3'
	list ports 'lan2'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.10.1'
	option netmask '255.255.255.0'

config interface 'wan'
	option device 'pon'
	option proto 'dhcp'
	option macaddr '77:15:55:00:00:02'
"#,
        );
        write_rel(
            root,
            "/etc/config/wireless",
            r#"config wifi-device 'radio0'
	option type 'mac80211'
	option path 'pci0000:00/0000:00:00.0/0000:01:00.0'
	option phy 'phy1'
	option band '2g'
	option channel '1'
	option htmode 'EHT40'
	option country 'CN'
	option macaddr '77:15:55:aa:00:01'

config wifi-iface 'qcn_ap_2g'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'OldDefault2G'
	option encryption 'none'
	option macaddr '77:15:55:aa:00:11'

config wifi-device 'radio1'
	option type 'mac80211'
	option path 'pci0000:00/0000:00:00.0/0000:01:00.0+1'
	option phy 'phy1'
	option band '5g'
	option channel '149'
	option htmode 'EHT160'
	option country 'CN'
	option macaddr '77:15:55:aa:00:02'

config wifi-iface 'qcn_ap_5g'
	option device 'radio1'
	option network 'lan'
	option mode 'ap'
	option ssid 'OldDefault5G'
	option encryption 'none'
	option macaddr '77:15:55:aa:00:12'
"#,
        );
        write_rel(
            root,
            "/etc/config/dhcp",
            "config dnsmasq\n\toption leasefile '/tmp/dhcp.leases'\nconfig dhcp 'lan'\n\toption interface 'lan'\n\toption start '100'\n\toption limit '150'\n",
        );
        write_rel(
            root,
            "/etc/config/firewall",
            "config defaults\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\nconfig zone\n\toption name 'lan'\n\tlist network 'lan'\n\toption input 'ACCEPT'\n\toption output 'ACCEPT'\n\toption forward 'ACCEPT'\nconfig zone\n\toption name 'wan'\n\tlist network 'wan'\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\n",
        );
        write_rel(root, "/etc/config/system", "config system\n\toption hostname 'G7715V5'\n");
    }

    #[test]
    fn crypto_matches_rfc8439_chacha20_and_rfc6070_pbkdf2_sha256_vectors() {
        // 1. RFC 8439 Section 2.4.2 ChaCha20 encryption test vector
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        chacha20_xor(&key, &nonce, 1, &mut msg).unwrap();
        let expected_hex = concat!(
            "6e2e359a2568f98041ba0728dd0d6981",
            "e97e7aec1d4360c20a27afccfd9fae0b",
            "f91b65c5524733ab8f593dabcd62b357",
            "1639d624e65152ab8f530c359f0861d8",
            "07ca0dbf500d6a6156a38e088a22b65e",
            "52bc514d16ccf806818ce91ab7793736",
            "5af90bbf74a35be6b40b8eedf2785e42",
            "874d"
        );
        assert_eq!(bytes_to_hex(&msg), expected_hex);

        // Decrypting again recovers exact plaintext
        chacha20_xor(&key, &nonce, 1, &mut msg).unwrap();
        assert_eq!(
            &msg,
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
        );

        // 2. PBKDF2-HMAC-SHA256 standard test vectors (RFC 7914 §11 / Wycheproof)
        let mut dk = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut dk);
        assert_eq!(
            bytes_to_hex(&dk),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );

        pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut dk);
        assert_eq!(
            bytes_to_hex(&dk),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        let mut dk40 = [0u8; 40];
        pbkdf2_hmac_sha256(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            &mut dk40,
        );
        assert_eq!(
            bytes_to_hex(&dk40),
            "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9"
        );
    }

    #[test]
    fn vault_aead_rejects_wrong_passphrase_every_1bit_flip_bad_magic_and_bad_version() {
        let payload = br#"{"schema":"ferro.vault.v1","schema_version":1,"exported_at_sec":1,"wan":[],"wifi":null,"ipsec_gw":null,"dns":null,"dhcp_leases":[],"port_forwards":[],"proxy_direct":[],"panel_led":null}"#;
        let pass = "VaultPassphrase!2026";
        let blob = encrypt_vault_bytes(payload, pass, MIN_KDF_ITERATIONS).unwrap();
        assert!(blob.starts_with(VAULT_MAGIC));
        assert_eq!(blob[11], VAULT_FORMAT_VERSION);

        // Valid decrypt round-trips cleanly
        let (pt, hdr) = decrypt_vault_bytes(&blob, pass).unwrap();
        assert_eq!(pt, payload);
        assert_eq!(hdr.format_version, 1);
        assert_eq!(hdr.iterations, MIN_KDF_ITERATIONS);

        // Wrong passphrase -> 400 VAULT_AUTH_FAILED
        let wrong_err = decrypt_vault_bytes(&blob, "WrongPassphrase!2026").unwrap_err();
        assert_eq!(wrong_err.status, 400);
        assert_eq!(wrong_err.code, "VAULT_AUTH_FAILED");

        // 1-bit flip in EVERY authenticated region (suite, flags, iterations, salt, nonce, ct_len,
        // first/middle/last ciphertext byte, and tag) -> 400 VAULT_AUTH_FAILED!
        let probe_offsets = [
            12,                           // suite_id
            13,                           // flags
            17,                           // iterations LSB
            18,                           // salt[0]
            33,                           // salt[15]
            34,                           // nonce[0]
            45,                           // nonce[11]
            49,                           // ct_len LSB
            VAULT_HEADER_LEN,             // ciphertext[0]
            VAULT_HEADER_LEN + 42,        // ciphertext mid
            blob.len() - VAULT_TAG_LEN - 1, // ciphertext last
            blob.len() - VAULT_TAG_LEN,   // tag[0]
            blob.len() - 1,               // tag[31]
        ];
        for &off in &probe_offsets {
            let mut tampered = blob.clone();
            tampered[off] ^= 0x01;
            let err = decrypt_vault_bytes(&tampered, pass).unwrap_err();
            assert_eq!(err.status, 400, "offset {off}");
            assert_eq!(err.code, "VAULT_AUTH_FAILED", "offset {off}");
        }

        // Bad magic -> 400 VAULT_INVALID_FORMAT
        let mut bad_magic = blob.clone();
        bad_magic[0] ^= 0x01;
        let err_magic = decrypt_vault_bytes(&bad_magic, pass).unwrap_err();
        assert_eq!(err_magic.status, 400);
        assert_eq!(err_magic.code, "VAULT_INVALID_FORMAT");

        // Unsupported version -> 400 VAULT_UNSUPPORTED_VERSION
        let mut bad_ver = blob.clone();
        bad_ver[11] = 9;
        let err_ver = decrypt_vault_bytes(&bad_ver, pass).unwrap_err();
        assert_eq!(err_ver.status, 400);
        assert_eq!(err_ver.code, "VAULT_UNSUPPORTED_VERSION");
    }

    #[test]
    fn export_strictly_strips_hardware_artifacts_while_preserving_all_logical_secrets() {
        let src = temp_sysroot("src_strip");
        populate_g100s_source_sysroot(&src);

        let bundle = VaultBundle::extract_from_sysroot(Some(&src));
        let json = bundle.to_json_string();

        // Zero board-specific hardware leakage in exported JSON!
        for forbidden in [
            "aa:bb:cc:dd:ee:01",
            "aa:bb:cc:dd:ee:02",
            "aa:bb:cc:dd:ee:10",
            "aa:bb:cc:dd:ee:11",
            "aa:bb:cc:dd:ee:12",
            "18000000.wmac",
            "phy0",
            "mt7996e",
            "caldata",
            "mtd3",
            "g100s-17n3",
            "board_name",
            "lan5",
            "wan_iface",
            "sfp_combo",
            "green:pon",
            "\"pon\"",
        ] {
            assert!(
                !json.contains(forbidden),
                "hardware-bound artifact '{forbidden}' leaked into portable vault JSON: {json}"
            );
        }

        // All 8 logical domains & secrets MUST be preserved accurately!
        assert!(json.contains("SuperSecretPPPoE#2026!"));
        assert!(json.contains("fiber_user@isp.net"));
        assert!(json.contains("FerroHome-2G"));
        assert!(json.contains("WifiPass2G!Secret88"));
        assert!(json.contains("FerroHome-5G"));
        assert!(json.contains("WifiPass5G!Ultra99"));
        assert!(json.contains("\"country\":\"US\""));
        assert!(json.contains("IpsecTopSecretPsk#998877"));
        assert!(json.contains("\"encap\":true"));
        assert!(json.contains("\"optimistic_cache\":true"));
        assert!(json.contains("00:11:22:33:44:55"));
        assert!(json.contains("Plex-Server"));
        assert!(json.contains("223.5.5.0/24"));
        assert!(json.contains("2400:3200::/32"));
        assert!(json.contains("\"panel_led\":false"));

        // Must round-trip cleanly through strict parser + validator
        let reparsed = VaultBundle::from_json_str(&json).unwrap();
        assert_eq!(reparsed, bundle);

        let _ = fs::remove_dir_all(&src);
    }

    #[test]
    fn cross_board_g100s_to_wired_only_f7015tv3_and_tx_rollback() {
        let src = temp_sysroot("g100s_src");
        let dst = temp_sysroot("f7015_dst");
        populate_g100s_source_sysroot(&src);
        populate_f7015tv3_target_sysroot(&dst);

        let pass = "CrossBoard#Migrate2026";
        let bundle = VaultBundle::extract_from_sysroot(Some(&src));
        let encrypted = encrypt_vault_bytes(
            bundle.to_json_string().as_bytes(),
            pass,
            MIN_KDF_ITERATIONS,
        )
        .unwrap();

        let (decrypted_bytes, _) = decrypt_vault_bytes(&encrypted, pass).unwrap();
        let parsed = VaultBundle::from_json_str(std::str::from_utf8(&decrypted_bytes).unwrap()).unwrap();

        // Detect target F7015TV3 board capabilities automatically
        let f7015_board = BoardCapabilities::detect(Some(&dst));
        assert_eq!(f7015_board.board_id, "f7015tv3");
        assert!(!f7015_board.has_wifi);
        assert!(!f7015_board.panel_led_supported);

        // Save original network file to verify rollback restores byte-for-byte
        let orig_net = fs::read_to_string(dst.join("etc/config/network")).unwrap();
        let orig_dhcp = fs::read_to_string(dst.join("etc/config/dhcp")).unwrap();

        // Dry-run preview plan
        let plan = plan_vault_import(&parsed, Some(&dst), &f7015_board, None).unwrap();
        assert_eq!(plan.domain_status("wan").unwrap().status, "apply");
        assert_eq!(plan.domain_status("wifi").unwrap().status, "skipped");
        assert_eq!(
            plan.domain_status("wifi").unwrap().reason.as_deref(),
            Some("target_wired_only_no_wifi")
        );
        assert_eq!(plan.domain_status("panel_led").unwrap().status, "skipped");
        assert_eq!(plan.domain_status("ipsec_gw").unwrap().status, "apply");
        assert_eq!(plan.domain_status("dns").unwrap().status, "apply");
        assert_eq!(plan.domain_status("dhcp_leases").unwrap().status, "apply");
        assert_eq!(plan.domain_status("port_forwards").unwrap().status, "apply");
        assert_eq!(plan.domain_status("proxy_direct").unwrap().status, "apply");
        assert!(plan.is_class_a);

        // Commit via FerroOS atomic TX engine
        let (_, tx_opt) = commit_vault_import(&plan, Some(&dst), &f7015_board).unwrap();
        let tx = tx_opt.expect("Class A vault import must arm timed rollback transaction");

        // Zero Wi-Fi file created on wired-only F7015TV3!
        assert!(!dst.join("etc/config/wireless").exists());

        // Target board's real hardware interfaces, MACs, and LAN bridge ports preserved!
        let new_net = fs::read_to_string(dst.join("etc/config/network")).unwrap();
        assert!(new_net.contains("option device 'pon'"));
        assert!(new_net.contains("option macaddr 'f7:01:57:00:00:01'"));
        assert!(new_net.contains("option macaddr 'f7:01:57:00:00:02'"));
        assert!(!new_net.contains("aa:bb:cc:dd:ee"));
        assert!(!new_net.contains("lan5"));
        // PPPoE credentials preserved!
        assert!(new_net.contains("option proto 'pppoe'"));
        assert!(new_net.contains("option username 'fiber_user@isp.net'"));
        assert!(new_net.contains("option password 'SuperSecretPPPoE#2026!'"));

        // IPsec gateway config including `encap='1'` and PSK preserved, with `wan_iface` stripped!
        let new_ipsec = fs::read_to_string(dst.join("etc/config/ipsec_gw")).unwrap();
        assert!(new_ipsec.contains("option encap '1'"));
        assert!(new_ipsec.contains("option psk 'IpsecTopSecretPsk#998877'"));
        assert!(!new_ipsec.contains("wan_iface"));
        assert!(dst.join("etc/ipsec-gw/enabled").exists());
        let ipsec_mode = fs::metadata(dst.join("etc/config/ipsec_gw"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ipsec_mode, 0o600);

        // DNS optimistic cache + DHCP static leases preserved!
        let new_dhcp = fs::read_to_string(dst.join("etc/config/dhcp")).unwrap();
        assert!(new_dhcp.contains("option optimistic_cache '1'"));
        assert!(new_dhcp.contains("option cachesize '2000'"));
        assert!(new_dhcp.contains("00:11:22:33:44:55"));
        assert!(new_dhcp.contains("192.168.10.20"));
        assert!(new_dhcp.contains("nas.lan"));

        // Firewall port forwards preserved alongside target zones!
        let new_fw = fs::read_to_string(dst.join("etc/config/firewall")).unwrap();
        assert!(new_fw.contains("Plex-Server"));
        assert!(new_fw.contains("WireGuard-Home"));
        assert!(new_fw.contains("32400"));

        // Proxy direct CIDRs migrated safely (with `enabled: false`!)
        let new_px = fs::read_to_string(dst.join("etc/ferro/proxy-mihomo.json")).unwrap();
        assert!(new_px.contains("\"enabled\":false"));
        assert!(new_px.contains("\"direct_offload\":true"));
        assert!(new_px.contains("223.5.5.0/24"));
        assert!(new_px.contains("2400:3200::/32"));

        // Panel LED untouched on F7015TV3!
        let new_sys = fs::read_to_string(dst.join("etc/config/system")).unwrap();
        assert!(!new_sys.contains("leds_off"));

        // Rollback via FerroOS atomic TX restores target board byte-for-byte!
        let rb = rollback_tx(Some(&dst), Some(&tx.tx_id), Some("net_tx")).unwrap();
        assert_eq!(rb.phase, "rolled_back");
        assert_eq!(fs::read_to_string(dst.join("etc/config/network")).unwrap(), orig_net);
        assert_eq!(fs::read_to_string(dst.join("etc/config/dhcp")).unwrap(), orig_dhcp);
        assert!(!dst.join("etc/config/ipsec_gw").exists());
        assert!(!dst.join("etc/ipsec-gw/enabled").exists());
        assert!(!dst.join("etc/ferro/proxy-mihomo.json").exists());

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn cross_board_g100s_to_generic_x86_64_preserves_eth0_eth1_and_skips_wifi() {
        let src = temp_sysroot("g100s_x86_src");
        let dst = temp_sysroot("x86_dst");
        populate_g100s_source_sysroot(&src);
        populate_x86_64_target_sysroot(&dst);

        let bundle = VaultBundle::extract_from_sysroot(Some(&src));
        let x86_board = BoardCapabilities::detect(Some(&dst));
        assert_eq!(x86_board.board_id, "x86-64-generic");
        assert!(!x86_board.has_wifi);
        assert!(!x86_board.panel_led_supported);

        let plan = plan_vault_import(&bundle, Some(&dst), &x86_board, None).unwrap();
        assert_eq!(plan.target_wan_device.as_deref(), Some("eth1"));
        assert_eq!(plan.target_lan_device.as_deref(), Some("br-lan"));
        assert_eq!(plan.domain_status("wifi").unwrap().status, "skipped");
        assert_eq!(plan.domain_status("panel_led").unwrap().status, "skipped");
        assert_eq!(plan.domain_status("wan").unwrap().status, "apply");

        let (_, tx_opt) = commit_vault_import(&plan, Some(&dst), &x86_board).unwrap();
        let tx = tx_opt.unwrap();

        // Target x86_64 `eth1` WAN & `eth0` LAN bridge & VM MACs MUST remain 100% intact!
        let new_net = fs::read_to_string(dst.join("etc/config/network")).unwrap();
        assert!(new_net.contains("option device 'eth1'"));
        assert!(new_net.contains("list ports 'eth0'"));
        assert!(new_net.contains("52:54:00:aa:bb:01"));
        assert!(new_net.contains("52:54:00:aa:bb:02"));
        assert!(!new_net.contains("'pon'"));
        assert!(new_net.contains("option proto 'pppoe'"));
        assert!(new_net.contains("SuperSecretPPPoE#2026!"));
        assert!(!dst.join("etc/config/wireless").exists());

        // Proxy on x86_64 defaults `npu_offload: false`!
        let new_px = fs::read_to_string(dst.join("etc/ferro/proxy-mihomo.json")).unwrap();
        assert!(new_px.contains("\"npu_offload\":false"));
        assert!(new_px.contains("1.2.4.0/24"));

        // Confirm TX cleanly terminates watchdog and finalizes state
        let conf = confirm_tx(Some(&dst), Some(&tx.tx_id), Some("net_tx")).unwrap();
        assert_eq!(conf.phase, "confirmed");

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn cross_board_g100s_mt7993_to_g7715v5_qcn9224_preserves_target_pcie_wifi_paths() {
        let src = temp_sysroot("g100s_wifi_src");
        let dst = temp_sysroot("g7715v5_dst");
        populate_g100s_source_sysroot(&src);
        populate_g7715v5_target_sysroot(&dst);

        let bundle = VaultBundle::extract_from_sysroot(Some(&src));
        let g77_board = BoardCapabilities::detect(Some(&dst));
        assert_eq!(g77_board.board_id, "g7715v5");
        assert!(g77_board.has_wifi);
        assert!(g77_board.panel_led_supported);

        let plan = plan_vault_import(&bundle, Some(&dst), &g77_board, None).unwrap();
        assert_eq!(plan.domain_status("wifi").unwrap().status, "apply");
        let (_, tx_opt) = commit_vault_import(&plan, Some(&dst), &g77_board).unwrap();
        let tx = tx_opt.unwrap();

        let new_wifi = fs::read_to_string(dst.join("etc/config/wireless")).unwrap();
        // Target QCN9224 PCIe paths, phy1, channels, and MACs strictly preserved!
        assert!(new_wifi.contains("pci0000:00/0000:00:00.0/0000:01:00.0"));
        assert!(new_wifi.contains("option phy 'phy1'"));
        assert!(new_wifi.contains("option channel '149'"));
        assert!(new_wifi.contains("77:15:55:aa:00:01"));
        assert!(!new_wifi.contains("18000000.wmac"));
        assert!(!new_wifi.contains("aa:bb:cc:dd:ee"));
        // Logical SSIDs, country, and secrets cleanly applied!
        assert!(new_wifi.contains("option country 'US'"));
        assert!(new_wifi.contains("option ssid 'FerroHome-2G'"));
        assert!(new_wifi.contains("option key 'WifiPass2G!Secret88'"));
        assert!(new_wifi.contains("option ssid 'FerroHome-5G'"));
        assert!(new_wifi.contains("option key 'WifiPass5G!Ultra99'"));

        let _ = confirm_tx(Some(&dst), Some(&tx.tx_id), Some("net_tx")).unwrap();
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn strict_anti_injection_rejects_malicious_payloads_with_zero_disk_writes() {
        let base_json = |patch: &str| {
            format!(
                r#"{{"schema":"ferro.vault.v1","schema_version":1,"exported_at_sec":1,{patch}}}"#
            )
        };

        let cases = [
            // 1. Hardware-bound `macaddr` smuggling
            base_json(r#""wan":[{"logical_id":"wan","proto":"dhcp","macaddr":"de:ad:be:ef:00:01"}]"#),
            // 2. Hardware-bound `board_name` smuggling
            base_json(r#""board_name":"zte,g100s-17n3""#),
            // 3. Attempting to overwrite LAN management interface
            base_json(r#""wan":[{"logical_id":"lan","proto":"dhcp"}]"#),
            // 4. UCI newline injection inside Wi-Fi SSID
            base_json(r#""wifi":{"country":"CN","ssids":[{"band":"5g","ssid":"Evil\n\toption macaddr 00:11","encryption":"sae","key":"12345678"}]}"#),
            // 5. Shell metacharacter injection in firewall port forward name
            base_json(r#""port_forwards":[{"name":"web; rm -rf /","proto":"tcp","src":"wan","src_dport":"8080","dest":"lan","dest_ip":"192.168.10.2","dest_port":"80","enabled":true}]"#),
            // 6. Invalid DNS server shell injection
            base_json(r#""dns":{"servers":["1.1.1.1; id"],"optimistic_cache":true,"noresolv":false,"rebind_protection":true,"dnssec":false,"hosts":[]}"#),
            // 7. `optimistic_cache=true` with `cachesize=0`
            base_json(r#""dns":{"servers":["1.1.1.1"],"cachesize":0,"optimistic_cache":true,"noresolv":false,"rebind_protection":true,"dnssec":false,"hosts":[]}"#),
            // 8. `noresolv=true` with no global DNS upstream
            base_json(r#""dns":{"servers":[],"optimistic_cache":false,"noresolv":true,"rebind_protection":true,"dnssec":false,"hosts":[]}"#),
            // 9. Zero-prefix CIDR bypass in proxy direct CIDRs
            base_json(r#""proxy_direct":[{"app":"mihomo","direct_offload":true,"direct_cidrs_v4":["0.0.0.0/0"],"direct_cidrs_v6":[]}]"#),
            // 10. Invalid MAC in DHCP static lease
            base_json(r#""dhcp_leases":[{"name":"nas","macs":["not-a-mac"],"ip":"192.168.10.50"}]"#),
        ];

        for (i, payload) in cases.iter().enumerate() {
            let res = VaultBundle::from_json_str(payload);
            assert!(
                res.is_err(),
                "malicious case #{i} unexpectedly accepted: {payload}"
            );
            let err = res.unwrap_err();
            assert_eq!(err.status, 400, "case #{i}: {err:?}");
        }

        // NAND read-only guard refuses import with 403 while permitting export/preview
        let dst = temp_sysroot("nand_ro");
        populate_f7015tv3_target_sysroot(&dst);
        let ro_board = BoardCapabilities::g100p_17n3_256m();
        assert!(ro_board.nand_read_only_guard);
        let empty_bundle = VaultBundle::from_json_str(&base_json(
            r#""wan":[],"wifi":null,"ipsec_gw":null,"dns":null,"dhcp_leases":[],"port_forwards":[],"proxy_direct":[],"panel_led":true"#,
        ))
        .unwrap();
        let plan = plan_vault_import(&empty_bundle, Some(&dst), &ro_board, None).unwrap();
        let ro_err = commit_vault_import(&plan, Some(&dst), &ro_board).unwrap_err();
        assert_eq!(ro_err.status, 403);
        assert_eq!(ro_err.code, "NAND_READ_ONLY_GUARD");
        let _ = fs::remove_dir_all(&dst);
    }

    fn send_uds(sock: &Path, raw: &[u8]) -> Vec<u8> {
        let mut s = UnixStream::connect(sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
        s.write_all(raw).unwrap();
        s.flush().unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        resp
    }

    fn split_http_resp(resp: &[u8]) -> (String, Vec<u8>) {
        let pos = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP CRLFCRLF delimiter");
        let head = String::from_utf8_lossy(&resp[..pos]).to_string();
        let body = resp[pos + 4..].to_vec();
        (head, body)
    }

    fn login_uds(sock: &Path, password: &str) -> (String, String) {
        let body = format!("{{\"username\":\"root\",\"password\":\"{password}\"}}");
        let req = format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let (head, resp_body) = split_http_resp(&send_uds(sock, req.as_bytes()));
        assert!(head.starts_with("HTTP/1.1 200 OK"), "login failed: {head}");
        let cookie_line = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap();
        let cookie = cookie_line
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .split(';')
            .next()
            .unwrap()
            .trim()
            .to_string();
        let body_str = String::from_utf8_lossy(&resp_body);
        let csrf = extract_json_string(&body_str, "csrf_token").unwrap();
        (cookie, csrf)
    }

    #[test]
    fn e2e_http_export_preview_import_redacts_secrets_and_rejects_tamper() {
        let src_dir = temp_sysroot("e2e_src");
        let dst_dir = temp_sysroot("e2e_dst");
        populate_g100s_source_sysroot(&src_dir);
        populate_x86_64_target_sysroot(&dst_dir);

        let src_sock = src_dir.join("run/src.sock");
        let dst_sock = dst_dir.join("run/dst.sock");

        let src_srv = ApidServer::start(ApidConfig {
            socket_path: src_sock.clone(),
            sysroot: Some(src_dir.clone()),
            auth: AuthConfig::for_test_only("root", "AdminPass#1"),
            blackbox_interval_ms: 500,
            boot_id: "vault-src-boot".to_string(),
            ..ApidConfig::default()
        })
        .unwrap();

        let dst_srv = ApidServer::start(ApidConfig {
            socket_path: dst_sock.clone(),
            sysroot: Some(dst_dir.clone()),
            auth: AuthConfig::for_test_only("root", "AdminPass#2"),
            blackbox_interval_ms: 500,
            boot_id: "vault-dst-boot".to_string(),
            ..ApidConfig::default()
        })
        .unwrap();

        let (src_cookie, src_csrf) = login_uds(&src_sock, "AdminPass#1");
        let (dst_cookie, dst_csrf) = login_uds(&dst_sock, "AdminPass#2");
        let vault_pass = "MyZeroTrustVault!2026";

        // 1. GET /api/system/vault/export MUST be rejected with 405 Method Not Allowed
        let get_req = format!(
            "GET /api/system/vault/export HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {src_cookie}\r\n\r\n"
        );
        let (get_head, _) = split_http_resp(&send_uds(&src_sock, get_req.as_bytes()));
        assert!(get_head.starts_with("HTTP/1.1 405 "), "{get_head}");

        // 2. POST /api/system/vault/export returns raw binary `.ferro` starting with `FERROVAULT1`
        let exp_body = format!("{{\"passphrase\":\"{vault_pass}\"}}");
        let exp_req = format!(
            "POST /api/system/vault/export HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {src_cookie}\r\nX-Ferro-CSRF: {src_csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            exp_body.len(),
            exp_body
        );
        let (exp_head, ferro_bytes) = split_http_resp(&send_uds(&src_sock, exp_req.as_bytes()));
        assert!(exp_head.starts_with("HTTP/1.1 200 OK"), "{exp_head}");
        assert!(ferro_bytes.starts_with(VAULT_MAGIC));

        // 3. Preview with WRONG passphrase on target x86_64 -> 400 VAULT_AUTH_FAILED
        let bad_prev_body = format!(
            "{{\"passphrase\":\"WrongPassword!\",\"vault_b64\":\"{}\"}}",
            base64_encode(&ferro_bytes)
        );
        let bad_prev_req = format!(
            "POST /api/system/vault/preview HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {dst_cookie}\r\nX-Ferro-CSRF: {dst_csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            bad_prev_body.len(),
            bad_prev_body
        );
        let (bad_head, bad_body) = split_http_resp(&send_uds(&dst_sock, bad_prev_req.as_bytes()));
        assert!(bad_head.starts_with("HTTP/1.1 400 "), "{bad_head}");
        assert!(
            String::from_utf8_lossy(&bad_body).contains("VAULT_AUTH_FAILED"),
            "{}",
            String::from_utf8_lossy(&bad_body)
        );

        // 4. Preview with 1-bit flipped ciphertext (raw binary mode!) -> 400 VAULT_AUTH_FAILED
        let mut flipped = ferro_bytes.clone();
        flipped[VAULT_HEADER_LEN + 5] ^= 0x01;
        let mut raw_flip_req = format!(
            "POST /api/system/vault/preview HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {dst_cookie}\r\nX-Ferro-CSRF: {dst_csrf}\r\nX-Ferro-Vault-Passphrase: {vault_pass}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            flipped.len()
        )
        .into_bytes();
        raw_flip_req.extend_from_slice(&flipped);
        let (flip_head, flip_body) = split_http_resp(&send_uds(&dst_sock, &raw_flip_req));
        assert!(flip_head.starts_with("HTTP/1.1 400 "), "{flip_head}");
        assert!(String::from_utf8_lossy(&flip_body).contains("VAULT_AUTH_FAILED"));

        // 5. Valid Preview on x86_64 -> 200 OK, zero plaintext secrets leaked, Wi-Fi skipped!
        let prev_body = format!(
            "{{\"passphrase\":\"{vault_pass}\",\"vault_b64\":\"{}\"}}",
            base64_encode(&ferro_bytes)
        );
        let prev_req = format!(
            "POST /api/system/vault/preview HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {dst_cookie}\r\nX-Ferro-CSRF: {dst_csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            prev_body.len(),
            prev_body
        );
        let (prev_head, prev_resp) = split_http_resp(&send_uds(&dst_sock, prev_req.as_bytes()));
        let prev_str = String::from_utf8_lossy(&prev_resp);
        assert!(prev_head.starts_with("HTTP/1.1 200 OK"), "{prev_head}\n{prev_str}");
        assert!(prev_str.contains("\"board_id\":\"x86-64-generic\""));
        assert!(prev_str.contains("\"target_wired_only_no_wifi\""));
        assert!(prev_str.contains("\"target_wan_device\":\"eth1\""));
        // Strict secret redaction in preview output!
        assert!(!prev_str.contains("SuperSecretPPPoE#2026!"));
        assert!(!prev_str.contains("IpsecTopSecretPsk#998877"));
        assert!(!prev_str.contains("WifiPass5G!Ultra99"));

        // 6. Valid Import on x86_64 -> 200 OK + atomic TX armed -> confirm via /api/tx/confirm!
        let imp_req = format!(
            "POST /api/system/vault/import HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {dst_cookie}\r\nX-Ferro-CSRF: {dst_csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            prev_body.len(),
            prev_body
        );
        let (imp_head, imp_resp) = split_http_resp(&send_uds(&dst_sock, imp_req.as_bytes()));
        let imp_str = String::from_utf8_lossy(&imp_resp);
        assert!(imp_head.starts_with("HTTP/1.1 200 OK"), "{imp_head}\n{imp_str}");
        assert!(imp_str.contains("\"imported\":true"));
        let tx_id = extract_json_string(&imp_str, "tx_id").expect("tx_id in import response");

        let conf_body = format!("{{\"tx_id\":\"{tx_id}\"}}");
        let conf_req = format!(
            "POST /api/tx/confirm HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {dst_cookie}\r\nX-Ferro-CSRF: {dst_csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            conf_body.len(),
            conf_body
        );
        let (conf_head, conf_resp) = split_http_resp(&send_uds(&dst_sock, conf_req.as_bytes()));
        assert!(
            conf_head.starts_with("HTTP/1.1 200 OK"),
            "{conf_head}\n{}",
            String::from_utf8_lossy(&conf_resp)
        );

        // Verify persisted target x86_64 config has secrets & preserved `eth1`
        let dst_net = fs::read_to_string(dst_dir.join("etc/config/network")).unwrap();
        assert!(dst_net.contains("option device 'eth1'"));
        assert!(dst_net.contains("SuperSecretPPPoE#2026!"));
        assert!(!dst_dir.join("etc/config/wireless").exists());

        src_srv.stop();
        dst_srv.stop();
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&dst_dir);
    }

    #[test]
    fn pt1500_wired_only_class_b_subset_panel_led_and_tproxy_conflict_guards() {
        let src = temp_sysroot("extra_src");
        populate_g100s_source_sysroot(&src);
        let bundle = VaultBundle::extract_from_sysroot(Some(&src));

        // 1. Wired-only PT1500 skips Wi-Fi & panel_led cleanly, and Class B subset commits
        //    WITHOUT creating /tmp/ferro-net-tx/manifest.json!
        let pt_dst = temp_sysroot("pt1500_dst");
        write_rel(&pt_dst, "/tmp/sysinfo/board_name", "youhua,pt1500-h10-2p5g\n");
        write_rel(
            &pt_dst,
            "/etc/config/dhcp",
            "config dnsmasq\n\toption leasefile '/tmp/dhcp.leases'\nconfig dhcp 'lan'\n\toption interface 'lan'\n\toption start '100'\n\toption limit '150'\n",
        );
        let pt_board = BoardCapabilities::detect(Some(&pt_dst));
        assert_eq!(pt_board.board_id, "pt1500-h10-2p5g");
        assert!(!pt_board.has_wifi);
        assert!(!pt_board.panel_led_supported);

        let full_plan = plan_vault_import(&bundle, Some(&pt_dst), &pt_board, None).unwrap();
        assert_eq!(full_plan.domain_status("wifi").unwrap().status, "skipped");
        assert_eq!(
            full_plan.domain_status("wifi").unwrap().reason.as_deref(),
            Some("target_wired_only_no_wifi")
        );
        assert_eq!(full_plan.domain_status("panel_led").unwrap().status, "skipped");

        let subset: BTreeSet<String> = ["dns", "dhcp_leases", "proxy_direct"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let class_b_plan =
            plan_vault_import(&bundle, Some(&pt_dst), &pt_board, Some(&subset)).unwrap();
        assert!(!class_b_plan.is_class_a);
        let (_, tx_opt) = commit_vault_import(&class_b_plan, Some(&pt_dst), &pt_board).unwrap();
        assert!(tx_opt.is_none(), "Class B subset must not arm 90s timed TX");
        assert!(!pt_dst.join("tmp/ferro-net-tx/manifest.json").exists());
        assert!(fs::read_to_string(pt_dst.join("etc/config/dhcp"))
            .unwrap()
            .contains("option optimistic_cache '1'"));
        assert!(fs::read_to_string(pt_dst.join("etc/ferro/proxy-mihomo.json"))
            .unwrap()
            .contains("223.5.5.0/24"));

        // 2. Panel LED migrates cleanly onto G100P-17N3 (safe non-Heyang GigaDevice NAND `c8 d1`)
        //    while preserving target board's hardware `config led` GPIO entries untouched!
        let g100p_dst = temp_sysroot("g100p_led_dst");
        write_rel(
            &g100p_dst,
            "/proc/device-tree/compatible",
            "zte,g100p-17n3-256m\0zte,zx279133\0",
        );
        write_rel(&g100p_dst, "/sys/class/mtd/mtd0/device/id", "c8 d1\n");
        write_rel(
            &g100p_dst,
            "/etc/config/system",
            "config system\n\toption hostname 'TargetG100P'\n\toption leds_off '0'\n\nconfig led 'led_sys'\n\toption sysfs 'blue:sys'\n",
        );
        let g100p_board = BoardCapabilities::detect(Some(&g100p_dst));
        assert_eq!(g100p_board.board_id, "g100p-17n3-256m");
        assert!(g100p_board.panel_led_supported);
        assert!(!g100p_board.nand_read_only_guard);

        let led_only: BTreeSet<String> = ["panel_led"].into_iter().map(str::to_string).collect();
        let led_plan =
            plan_vault_import(&bundle, Some(&g100p_dst), &g100p_board, Some(&led_only)).unwrap();
        assert_eq!(led_plan.domain_status("panel_led").unwrap().status, "apply");
        let (_, led_tx) = commit_vault_import(&led_plan, Some(&g100p_dst), &g100p_board).unwrap();
        assert!(led_tx.is_none());
        let sys_after = fs::read_to_string(g100p_dst.join("etc/config/system")).unwrap();
        assert!(sys_after.contains("option leds_off '1'"));
        assert!(sys_after.contains("option sysfs 'blue:sys'"));
        assert!(!sys_after.contains("green:pon"));

        // 3. IPsec enabled in vault + active TPROXY proxy on target -> 409 PROXY_IPSEC_CONFLICT,
        //    zero disk mutations!
        let conflict_dst = temp_sysroot("tproxy_conflict_dst");
        populate_x86_64_target_sysroot(&conflict_dst);
        write_rel(
            &conflict_dst,
            "/etc/ferro/proxy-mihomo.json",
            r#"{"enabled":true,"mode":"tproxy","webui_port":9090,"tproxy_port":7893,"npu_offload":false}"#,
        );
        let c_board = BoardCapabilities::detect(Some(&conflict_dst));
        let ipsec_only: BTreeSet<String> = ["ipsec_gw"].into_iter().map(str::to_string).collect();
        let c_plan =
            plan_vault_import(&bundle, Some(&conflict_dst), &c_board, Some(&ipsec_only)).unwrap();
        let c_err = commit_vault_import(&c_plan, Some(&conflict_dst), &c_board).unwrap_err();
        assert_eq!(c_err.status, 409);
        assert_eq!(c_err.code, "PROXY_IPSEC_CONFLICT");
        assert!(!conflict_dst.join("etc/config/ipsec_gw").exists());

        // 4. Short passphrase rejected on export WITHOUT echoing secret
        let req_short = HttpRequest {
            method: "POST".to_string(),
            target: "/api/system/vault/export".to_string(),
            path: "/api/system/vault/export".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: br#"{"passphrase":"tiny99","format":"json"}"#.to_vec(),
        };
        let resp_short = handle_vault_export(&req_short, Some(&src), &BoardCapabilities::g100s_17n3(), "req-short");
        assert_eq!(resp_short.status, 400);
        let short_body = String::from_utf8_lossy(&resp_short.body);
        assert!(!short_body.contains("tiny99"), "passphrase leaked in error: {short_body}");

        // 5. JSON export format (`"format":"json"`) round-trips cleanly
        let req_json = HttpRequest {
            method: "POST".to_string(),
            target: "/api/system/vault/export".to_string(),
            path: "/api/system/vault/export".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: br#"{"passphrase":"StrongJsonVault!2026","format":"json"}"#.to_vec(),
        };
        let resp_json = handle_vault_export(&req_json, Some(&src), &BoardCapabilities::g100s_17n3(), "req-json");
        assert_eq!(resp_json.status, 200);
        let j_str = String::from_utf8_lossy(&resp_json.body);
        let b64 = extract_json_string(&j_str, "vault_b64").expect("vault_b64 in json export");
        let raw_blob = base64_decode(&b64).unwrap();
        assert!(raw_blob.starts_with(VAULT_MAGIC));
        let (pt, _) = decrypt_vault_bytes(&raw_blob, "StrongJsonVault!2026").unwrap();
        let mut decoded_bundle =
            VaultBundle::from_json_str(std::str::from_utf8(&pt).unwrap()).unwrap();
        assert!(decoded_bundle.exported_at_sec >= bundle.exported_at_sec);
        decoded_bundle.exported_at_sec = bundle.exported_at_sec;
        assert_eq!(decoded_bundle, bundle);

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&pt_dst);
        let _ = fs::remove_dir_all(&g100p_dst);
        let _ = fs::remove_dir_all(&conflict_dst);
    }
}
