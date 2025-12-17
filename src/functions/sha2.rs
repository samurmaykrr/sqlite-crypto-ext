//! SHA-2 family cryptographic hash functions for SQLite.
//!
//! SHA-2 (Secure Hash Algorithm 2) is a set of cryptographic hash functions
//! designed by the NSA and published by NIST in 2001. It's widely used and
//! considered secure for most applications.
//!
//! # Algorithm Family
//!
//! ```text
//! SHA-2 Family
//! ├── SHA-224 (224 bits)
//! ├── SHA-256 (256 bits) ← Most common
//! ├── SHA-384 (384 bits)
//! ├── SHA-512 (512 bits)
//! ├── SHA-512/224
//! └── SHA-512/256
//! ```
//!
//! This module implements the three most commonly used variants:
//! SHA-256, SHA-384, and SHA-512.
//!
//! # Security & Performance
//!
//! | Algorithm | Output  | Block Size | Rounds | Security Level      |
//! |-----------|---------|------------|--------|---------------------|
//! | SHA-256   | 256-bit | 512-bit    | 64     | 128-bit (2^128)     |
//! | SHA-384   | 384-bit | 1024-bit   | 80     | 192-bit (2^192)     |
//! | SHA-512   | 512-bit | 1024-bit   | 80     | 256-bit (2^256)     |
//!
//! # Use Cases
//!
//! - **SHA-256**: General-purpose hashing, digital signatures, certificates
//! - **SHA-384**: High security applications, government standards
//! - **SHA-512**: Maximum security, 64-bit optimized systems
//!
//! # Functions
//!
//! - `sha256(data)` - SHA-256 hash (256-bit output)
//! - `sha384(data)` - SHA-384 hash (384-bit output)
//! - `sha512(data)` - SHA-512 hash (512-bit output)

use rusqlite::types::Value;
use rusqlite::{functions::Context, Connection, Result as SqliteResult};
use sha2::{Digest, Sha256, Sha384, Sha512};

/// Registers SHA-2 family hash functions with a SQLite connection.
///
/// # Functions Registered
///
/// - `sha256(data BLOB/TEXT) -> TEXT` (64 hex chars)
/// - `sha384(data BLOB/TEXT) -> TEXT` (96 hex chars)
/// - `sha512(data BLOB/TEXT) -> TEXT` (128 hex chars)
///
/// All functions are marked as DETERMINISTIC.
///
/// # Example
///
/// ```rust,ignore
/// use rusqlite::Connection;
/// use sqlite_crypto_ext::functions::sha2;
///
/// let conn = Connection::open_in_memory()?;
/// sha2::register(&conn)?;
///
/// // SHA-256 (most common)
/// let hash: String = conn.query_row(
///     "SELECT sha256('hello world')",
///     [],
///     |row| row.get(0)
/// )?;
///
/// // SHA-512 (maximum security)
/// let hash: String = conn.query_row(
///     "SELECT sha512('sensitive data')",
///     [],
///     |row| row.get(0)
/// )?;
/// ```
pub fn register(conn: &Connection) -> SqliteResult<()> {
    conn.create_scalar_function(
        "sha256",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        sha256_impl,
    )?;

    conn.create_scalar_function(
        "sha384",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        sha384_impl,
    )?;

    conn.create_scalar_function(
        "sha512",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        sha512_impl,
    )?;

    Ok(())
}

/// Implementation of `sha256()` SQL function.
///
/// Computes SHA-256 hash (256-bit output).
///
/// # SQL Signature
///
/// ```sql
/// sha256(data BLOB/TEXT) -> TEXT
/// ```
///
/// # Output
///
/// Returns 64-character hexadecimal string (256 bits / 4 = 64 hex chars)
///
/// # Example Output
///
/// ```text
/// sha256('hello world')
/// → b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9
/// ```
fn sha256_impl(ctx: &Context) -> SqliteResult<Value> {
    let data = ctx.get_raw(0).as_bytes()?;
    let hash = Sha256::digest(data);
    Ok(Value::Text(hex::encode(hash)))
}

/// Implementation of `sha384()` SQL function.
///
/// Computes SHA-384 hash (384-bit output).
///
/// # SQL Signature
///
/// ```sql
/// sha384(data BLOB/TEXT) -> TEXT
/// ```
///
/// # Output
///
/// Returns 96-character hexadecimal string (384 bits / 4 = 96 hex chars)
///
/// # Note
///
/// SHA-384 is essentially a truncated version of SHA-512, providing
/// a middle ground between SHA-256 and SHA-512.
fn sha384_impl(ctx: &Context) -> SqliteResult<Value> {
    let data = ctx.get_raw(0).as_bytes()?;
    let hash = Sha384::digest(data);
    Ok(Value::Text(hex::encode(hash)))
}

/// Implementation of `sha512()` SQL function.
///
/// Computes SHA-512 hash (512-bit output).
///
/// # SQL Signature
///
/// ```sql
/// sha512(data BLOB/TEXT) -> TEXT
/// ```
///
/// # Output
///
/// Returns 128-character hexadecimal string (512 bits / 4 = 128 hex chars)
///
/// # Performance
///
/// SHA-512 is often faster than SHA-256 on 64-bit systems due to
/// its use of 64-bit operations.
fn sha512_impl(ctx: &Context) -> SqliteResult<Value> {
    let data = ctx.get_raw(0).as_bytes()?;
    let hash = Sha512::digest(data);
    Ok(Value::Text(hex::encode(hash)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();

        let hash: String = conn
            .query_row("SELECT sha256('hello world')", [], |row| row.get(0))
            .unwrap();

        // Expected SHA-256 of "hello world"
        let expected = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
        assert_eq!(hash, expected);
    }

    #[test]
    fn test_sha384() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();

        let hash: String = conn
            .query_row("SELECT sha384('hello world')", [], |row| row.get(0))
            .unwrap();

        // Expected SHA-384 of "hello world"
        let expected = "fdbd8e75a67f29f701a4e040385e2e23986303ea10239211af907fcbb83578b3e417cb71ce646efd0819dd8c088de1bd";
        assert_eq!(hash, expected);
    }

    #[test]
    fn test_sha512() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();

        let hash: String = conn
            .query_row("SELECT sha512('hello world')", [], |row| row.get(0))
            .unwrap();

        // Expected SHA-512 of "hello world"
        let expected = "309ecc489c12d6eb4cc40f50c902f2b4d0ed77ee511a7c7a9bcd3ca86d4cd86f989dd35bc5ff499670da34255b45b0cfd830e81f605dcf7dc5542e93ae9cd76f";
        assert_eq!(hash, expected);
    }
}
