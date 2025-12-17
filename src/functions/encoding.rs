//! Binary data encoding/decoding functions for SQLite.
//!
//! This module provides utilities for converting between binary data and
//! text representations (hexadecimal and Base64).
//!
//! # Encoding Overview
//!
//! ```text
//! Binary Data (bytes)
//!       ↓              ↑
//!    encode         decode
//!       ↓              ↑
//! Text Representation
//! ```
//!
//! # Supported Encodings
//!
//! ## Hexadecimal (Base16)
//!
//! - **Characters**: 0-9, a-f (case-insensitive for decode)
//! - **Expansion**: 2x (each byte → 2 hex chars)
//! - **Use cases**: Hash output, binary debugging, SQL-friendly binary
//!
//! ```text
//! Example: "hello" → 68656c6c6f
//!          h=0x68, e=0x65, l=0x6c, l=0x6c, o=0x6f
//! ```
//!
//! ## Base64 (RFC 4648)
//!
//! - **Characters**: A-Z, a-z, 0-9, +, / (with = padding)
//! - **Expansion**: ~1.33x (3 bytes → 4 chars)
//! - **Use cases**: Email, JSON, URLs, compact binary representation
//!
//! ```text
//! Example: "hello" → aGVsbG8=
//!          (base64 encoding of bytes 68 65 6c 6c 6f)
//! ```
//!
//! # Functions
//!
//! - `hex_encode(data)` - Encode bytes to hexadecimal
//! - `hex_decode(hex)` - Decode hexadecimal to bytes
//! - `base64_encode(data)` - Encode bytes to Base64
//! - `base64_decode(base64)` - Decode Base64 to bytes

use base64::{engine::general_purpose, Engine as _};
use rusqlite::types::Value;
use rusqlite::{functions::Context, Connection, Result as SqliteResult};

/// Registers encoding/decoding utility functions with a SQLite connection.
///
/// # Functions Registered
///
/// - `hex_encode(data BLOB/TEXT) -> TEXT`
/// - `hex_decode(hex TEXT) -> BLOB/TEXT`
/// - `base64_encode(data BLOB/TEXT) -> TEXT`
/// - `base64_decode(base64 TEXT) -> BLOB/TEXT`
///
/// All functions are marked as DETERMINISTIC.
///
/// # Example
///
/// ```rust,ignore
/// use rusqlite::Connection;
/// use sqlite_crypto_ext::functions::encoding;
///
/// let conn = Connection::open_in_memory()?;
/// encoding::register(&conn)?;
///
/// // Hex encoding
/// let hex: String = conn.query_row(
///     "SELECT hex_encode('hello')",
///     [],
///     |row| row.get(0)
/// )?;
/// assert_eq!(hex, "68656c6c6f");
///
/// // Base64 encoding
/// let b64: String = conn.query_row(
///     "SELECT base64_encode('hello')",
///     [],
///     |row| row.get(0)
/// )?;
/// assert_eq!(b64, "aGVsbG8=");
/// ```
pub fn register(conn: &Connection) -> SqliteResult<()> {
    conn.create_scalar_function(
        "hex_encode",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        hex_encode_impl,
    )?;

    conn.create_scalar_function(
        "hex_decode",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        hex_decode_impl,
    )?;

    conn.create_scalar_function(
        "base64_encode",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        base64_encode_impl,
    )?;

    conn.create_scalar_function(
        "base64_decode",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        base64_decode_impl,
    )?;

    Ok(())
}

/// Implementation of `hex_encode()` SQL function.
///
/// Converts binary data to lowercase hexadecimal string.
///
/// # SQL Signature
///
/// ```sql
/// hex_encode(data BLOB/TEXT) -> TEXT
/// ```
///
/// # Output Format
///
/// Each byte is represented as two hexadecimal characters (0-9, a-f).
/// Output length is exactly 2x input length.
fn hex_encode_impl(ctx: &Context) -> SqliteResult<Value> {
    let data = ctx.get_raw(0).as_bytes()?;
    Ok(Value::Text(hex::encode(data)))
}

/// Implementation of `hex_decode()` SQL function.
///
/// Converts hexadecimal string back to binary data.
///
/// # SQL Signature
///
/// ```sql
/// hex_decode(hex TEXT) -> BLOB/TEXT
/// ```
///
/// # Input Requirements
///
/// - Must contain only hex characters (0-9, a-f, A-F)
/// - Must have even length (2 chars per byte)
///
/// # Return Type
///
/// Attempts to return as TEXT if bytes form valid UTF-8,
/// otherwise returns BLOB.
///
/// # Errors
///
/// Returns SQL error for invalid hex input.
fn hex_decode_impl(ctx: &Context) -> SqliteResult<Value> {
    let hex_str = ctx.get::<String>(0)?;

    match hex::decode(&hex_str) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => Ok(Value::Text(text)),
            Err(_) => Ok(Value::Blob(hex::decode(&hex_str).unwrap())),
        },
        Err(e) => Err(rusqlite::Error::UserFunctionError(
            format!("Hex decode error: {}", e).into(),
        )),
    }
}

/// Implementation of `base64_encode()` SQL function.
///
/// Converts binary data to Base64 string using standard encoding (RFC 4648).
///
/// # SQL Signature
///
/// ```sql
/// base64_encode(data BLOB/TEXT) -> TEXT
/// ```
///
/// # Output Format
///
/// Standard Base64 alphabet with padding:
/// - Characters: A-Z, a-z, 0-9, +, /
/// - Padding: = (added to make length multiple of 4)
/// - Output length: ceil(input_length * 4 / 3)
fn base64_encode_impl(ctx: &Context) -> SqliteResult<Value> {
    let data = ctx.get_raw(0).as_bytes()?;
    Ok(Value::Text(general_purpose::STANDARD.encode(data)))
}

/// Implementation of `base64_decode()` SQL function.
///
/// Converts Base64 string back to binary data.
///
/// # SQL Signature
///
/// ```sql
/// base64_decode(base64 TEXT) -> BLOB/TEXT
/// ```
///
/// # Input Requirements
///
/// - Must contain only Base64 characters (A-Z, a-z, 0-9, +, /, =)
/// - Padding must be correct (if present)
///
/// # Return Type
///
/// Attempts to return as TEXT if bytes form valid UTF-8,
/// otherwise returns BLOB.
///
/// # Errors
///
/// Returns SQL error for invalid Base64 input.
fn base64_decode_impl(ctx: &Context) -> SqliteResult<Value> {
    let base64_str = ctx.get::<String>(0)?;

    match general_purpose::STANDARD.decode(&base64_str) {
        Ok(bytes) => match String::from_utf8(bytes.clone()) {
            Ok(text) => Ok(Value::Text(text)),
            Err(_) => Ok(Value::Blob(bytes)),
        },
        Err(e) => Err(rusqlite::Error::UserFunctionError(
            format!("Base64 decode error: {}", e).into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_encode_decode() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();

        // Test encoding
        let encoded: String = conn
            .query_row("SELECT hex_encode('hello')", [], |row| row.get(0))
            .unwrap();
        assert_eq!(encoded, "68656c6c6f");

        // Test decoding
        let decoded: String = conn
            .query_row("SELECT hex_decode('68656c6c6f')", [], |row| row.get(0))
            .unwrap();
        assert_eq!(decoded, "hello");
    }

    #[test]
    fn test_base64_encode_decode() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();

        // Test encoding
        let encoded: String = conn
            .query_row("SELECT base64_encode('hello world')", [], |row| row.get(0))
            .unwrap();
        assert_eq!(encoded, "aGVsbG8gd29ybGQ=");

        // Test decoding
        let decoded: String = conn
            .query_row("SELECT base64_decode('aGVsbG8gd29ybGQ=')", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(decoded, "hello world");
    }
}
