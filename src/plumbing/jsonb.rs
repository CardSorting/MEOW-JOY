// [LAYER: PLUMBING]
//! Sovereign Binary JSONB (`GLXB` v1/v2/v3) framing codec and deterministic 64-bit FNV-1a
//! shard partitioning — 100% wire-compatible with `HEAV3NS-OVER`.
//!
//! Wire layout (`GLXB` v3):
//!   [0..4]   magic = b"GLXB"
//!   [4..6]   version = 3u16 LE
//!   [6]      encoding = 0 (raw) | 1 (zlib fast) | 2 (zlib balanced)
//!   [7..11]  raw_body_len = u32 LE
//!   [11..15] raw_body_fnv32 = u32 LE integrity checksum
//!   [15..]   payload (raw or zlib compressed `[count:u32][len:u32][json_bytes]...`)
//!
//! Also provides `encode_compressed_blob` / `decode_compressed_blob` for binary cache payloads
//! (e.g. `bincode` snapshots) wrapped in the same FNV-32 integrity-checked `GLXB` v3 envelope.

use crate::plumbing::compression::{
    ENCODING_RAW, ENCODING_ZLIB, compress_winner_take_all, decompress_checked,
};
use serde::{Serialize, de::DeserializeOwned};

pub const JSONB_MAGIC: &[u8; 4] = b"GLXB";
const JSONB_VERSION_V1: u16 = 1;
const JSONB_VERSION_V2: u16 = 2;
const JSONB_VERSION_V3: u16 = 3;

fn fnv1a_32_bytes(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

pub fn is_jsonb_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && &bytes[0..4] == JSONB_MAGIC
}

/// Deterministic 64-bit FNV-1a shard index in `0..num_shards.max(1)`.
pub fn shard_index_for_id(key: &str, num_shards: usize) -> usize {
    let shards = num_shards.max(1);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (hash as usize) % shards
}

/// Deterministic 64-bit FNV-1a shard index for raw byte keys (e.g. `OsStr` / path bytes).
pub fn shard_index_for_bytes(key: &[u8], num_shards: usize) -> usize {
    let shards = num_shards.max(1);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (hash as usize) % shards
}

/// Wraps an arbitrary raw byte payload (such as a `bincode` cache snapshot) in an
/// integrity-checked, winner-take-all zlib-compressed `GLXB` v3 frame.
pub fn encode_glxb_blob(raw_body: &[u8]) -> Result<(Vec<u8>, bool), String> {
    let raw_len: u32 = raw_body
        .len()
        .try_into()
        .map_err(|_| "JSONB_OVERFLOW: payload exceeds u32::MAX".to_string())?;
    let checksum = fnv1a_32_bytes(raw_body);
    let (encoding, payload) = compress_winner_take_all(raw_body)?;
    let mut out = Vec::with_capacity(15 + payload.len());
    out.extend_from_slice(JSONB_MAGIC);
    out.extend_from_slice(&JSONB_VERSION_V3.to_le_bytes());
    out.push(encoding);
    out.extend_from_slice(&raw_len.to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok((out, encoding == ENCODING_ZLIB))
}

/// Decodes and FNV-32 verifies a `GLXB` v3 blob frame.
pub fn decode_glxb_blob(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() < 15 {
        return Err("JSONB_TRUNCATED: v3 header shorter than 15 bytes".to_string());
    }
    if &bytes[0..4] != JSONB_MAGIC {
        return Err("JSONB_BAD_MAGIC: invalid GLXB header".to_string());
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != JSONB_VERSION_V3 {
        return Err(format!("JSONB_UNSUPPORTED_BLOB_VERSION: {version}"));
    }
    let encoding = bytes[6];
    let raw_len = u32::from_le_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]) as usize;
    let expected_crc = u32::from_le_bytes([bytes[11], bytes[12], bytes[13], bytes[14]]);
    let raw_body = decompress_checked(encoding, raw_len, &bytes[15..])?;
    let actual_crc = fnv1a_32_bytes(&raw_body);
    if actual_crc != expected_crc {
        return Err(format!(
            "JSONB_CHECKSUM_MISMATCH: expected {expected_crc:#010x}, got {actual_crc:#010x}"
        ));
    }
    Ok(raw_body)
}

fn encode_records_body<T: Serialize>(records: &[T]) -> Result<Vec<u8>, String> {
    let count: u32 = records
        .len()
        .try_into()
        .map_err(|_| "JSONB_OVERFLOW: record count exceeds u32::MAX".to_string())?;
    let mut body = Vec::with_capacity(4 + records.len().saturating_mul(128));
    body.extend_from_slice(&count.to_le_bytes());
    for rec in records {
        let payload = serde_json::to_vec(rec)
            .map_err(|e| format!("JSONB_ENCODE_ERR: failed to serialize record: {e}"))?;
        let len: u32 = payload
            .len()
            .try_into()
            .map_err(|_| "JSONB_OVERFLOW: record exceeds u32::MAX bytes".to_string())?;
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(&payload);
    }
    Ok(body)
}

fn decode_records_body<T: DeserializeOwned>(body: &[u8]) -> Result<Vec<T>, String> {
    if body.len() < 4 {
        return Err("JSONB_TRUNCATED: shard body too short for record count".to_string());
    }
    let count = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
    let mut out = Vec::with_capacity(count.min(4096));
    let mut pos = 4usize;
    for idx in 0..count {
        if pos + 4 > body.len() {
            return Err(format!("JSONB_TRUNCATED: missing length prefix at index {idx}"));
        }
        let len = u32::from_le_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + len > body.len() {
            return Err(format!("JSONB_TRUNCATED: payload truncated at index {idx}"));
        }
        let rec: T = serde_json::from_slice(&body[pos..pos + len])
            .map_err(|e| format!("JSONB_DECODE_ERR: invalid record at index {idx}: {e}"))?;
        out.push(rec);
        pos += len;
    }
    if pos != body.len() {
        return Err(format!(
            "JSONB_TRAILING_BYTES: unexpected {} trailing byte(s)",
            body.len() - pos
        ));
    }
    Ok(out)
}

/// Encodes a slice of records into integrity-checked, winner-take-all zlib-compressed `GLXB` v3 JSONB.
pub fn encode_compressed_jsonb_shard<T: Serialize>(
    records: &[T],
) -> Result<(Vec<u8>, usize, bool), String> {
    let raw_body = encode_records_body(records)?;
    let raw_len = raw_body.len();
    let (out, compressed) = encode_glxb_blob(&raw_body)?;
    Ok((out, raw_len, compressed))
}

/// Decodes `GLXB` v1 (raw), v2 (compressed), or v3 (compressed + FNV-32 integrity check).
pub fn decode_jsonb_shard<T: DeserializeOwned>(bytes: &[u8]) -> Result<Vec<T>, String> {
    if bytes.len() < 10 {
        return Err("JSONB_TRUNCATED: header shorter than 10 bytes".to_string());
    }
    if &bytes[0..4] != JSONB_MAGIC {
        return Err("JSONB_BAD_MAGIC: invalid GLXB header".to_string());
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    match version {
        JSONB_VERSION_V1 => decode_records_body(&bytes[6..]),
        JSONB_VERSION_V2 => {
            if bytes.len() < 11 {
                return Err("JSONB_TRUNCATED: v2 header shorter than 11 bytes".to_string());
            }
            let encoding = bytes[6];
            let raw_len = u32::from_le_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]) as usize;
            let raw_body = decompress_checked(encoding, raw_len, &bytes[11..])?;
            decode_records_body(&raw_body)
        }
        JSONB_VERSION_V3 => {
            let raw_body = decode_glxb_blob(bytes)?;
            decode_records_body(&raw_body)
        }
        other => Err(format!("JSONB_UNSUPPORTED_VERSION: {other}")),
    }
}

/// Encodes a slice of records into uncompressed (`ENCODING_RAW`), FNV-32 integrity-checked `GLXB` v3 JSONB.
pub fn encode_raw_jsonb_shard<T: Serialize>(
    records: &[T],
) -> Result<(Vec<u8>, usize, bool), String> {
    let raw_body = encode_records_body(records)?;
    let raw_len: u32 = raw_body
        .len()
        .try_into()
        .map_err(|_| "JSONB_OVERFLOW: shard raw size exceeds u32::MAX".to_string())?;
    let checksum = fnv1a_32_bytes(&raw_body);
    let mut out = Vec::with_capacity(15 + raw_body.len());
    out.extend_from_slice(JSONB_MAGIC);
    out.extend_from_slice(&JSONB_VERSION_V3.to_le_bytes());
    out.push(ENCODING_RAW);
    out.extend_from_slice(&raw_len.to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&raw_body);
    Ok((out, raw_body.len(), false))
}

/// Encodes a single typed document into compressed `GLXB` v3 JSONB bytes.
pub fn encode_jsonb_document<T: Serialize>(doc: &T) -> Result<(Vec<u8>, bool), String> {
    let slice = std::slice::from_ref(doc);
    let (bytes, _, compressed) = encode_compressed_jsonb_shard(slice)?;
    Ok((bytes, compressed))
}

/// Decodes a single typed document from binary `GLXB` JSONB bytes (or transparently falls back to UTF-8 JSON if non-GLXB).
pub fn decode_jsonb_or_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    if is_jsonb_magic(bytes) {
        let mut items: Vec<T> = decode_jsonb_shard(bytes)?;
        if items.len() != 1 {
            return Err(format!(
                "JSONB_DOCUMENT_ARITY: expected 1 document, found {}",
                items.len()
            ));
        }
        Ok(items.remove(0))
    } else {
        serde_json::from_slice::<T>(bytes)
            .map_err(|e| format!("JSON_DECODE_ERR: invalid JSON state document: {e}"))
    }
}
