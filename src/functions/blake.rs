//! BLAKE family cryptographic hash functions for SQLite.
//!
//! This module provides BLAKE2 and BLAKE3 hash functions, which are high-performance
//! alternatives to SHA-2 and SHA-3.
//!
//! # BLAKE Family Evolution
//!
//! ```text
//! BLAKE (2008)
//!   │
//!   ├─► BLAKE2 (2012)
//!   │    ├─► BLAKE2b (optimized for 64-bit platforms)
//!   │    └─► BLAKE2s (optimized for 8-32 bit platforms)
//!   │
//!   └─► BLAKE3 (2020)
//!        • Faster than BLAKE2
//!        • Parallelizable
//!        • Tree-based hashing
//! ```
//!
//! # Algorithm Comparison
//!
//! | Algorithm | Output Size | Platform     | Speed vs SHA-256 |
//! |-----------|-------------|--------------|------------------|
//! | BLAKE2b   | 512 bits    | 64-bit       | ~3x faster       |
//! | BLAKE2s   | 256 bits    | 8-32 bit     | ~2x faster       |
//! | BLAKE3    | 256 bits    | All (SIMD)   | ~10x faster      |
//!
//! # Functions
//!
//! - `blake2b(data)` - BLAKE2b-512 hash
//! - `blake2s(data)` - BLAKE2s-256 hash
//! - `blake3(data)` - BLAKE3 hash
//!
//! # Security
//!
//! All BLAKE variants are considered cryptographically secure and have
//! no known vulnerabilities. BLAKE2 was a SHA-3 finalist.
//!
//! # Use Cases
//!
//! - **BLAKE2b**: General-purpose hashing on modern systems
//! - **BLAKE2s**: Embedded systems, IoT devices
//! - **BLAKE3**: High-throughput applications, parallel processing

use blake2::{Blake2b512, Blake2s256, Digest as Blake2Digest};
use blake3;
use rusqlite::types::Value;
use rusqlite::{functions::Context, Connection, Result as SqliteResult};

/// Registers BLAKE family hash functions with a SQLite connection.
///
/// # Functions Registered
///
/// - `blake2b(data BLOB/TEXT) -> TEXT` (512-bit hash)
/// - `blake2s(data BLOB/TEXT) -> TEXT` (256-bit hash)
/// - `blake3(data BLOB/TEXT) -> TEXT` (256-bit hash)
///
/// All functions are marked as DETERMINISTIC for query optimization.
///
/// # Example
///
/// ```rust,ignore
/// use rusqlite::Connection;
/// use sqlite_crypto_ext::functions::blake;
///
/// let conn = Connection::open_in_memory()?;
/// blake::register(&conn)?;
///
/// // BLAKE2b (512-bit)
/// let hash: String = conn.query_row(
///     "SELECT blake2b('hello world')",
///     [],
///     |row| row.get(0)
/// )?;
///
/// // BLAKE3 (fastest)
/// let hash: String = conn.query_row(
///     "SELECT blake3('hello world')",
///     [],
///     |row| row.get(0)
/// )?;
/// ```
pub fn register(conn: &Connection) -> SqliteResult<()> {
    conn.create_scalar_function(
        "blake2b",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        blake2b_impl,
    )?;

    conn.create_scalar_function(
        "blake2s",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        blake2s_impl,
    )?;

    conn.create_scalar_function(
        "blake3",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        blake3_impl,
    )?;

    Ok(())
}

/// Implementation of `blake2b()` SQL function.
///
/// Computes BLAKE2b-512 hash (optimized for 64-bit platforms).
///
/// # SQL Signature
///
/// ```sql
/// blake2b(data BLOB/TEXT) -> TEXT
/// ```
///
/// # Output
///
/// Returns 128-character hexadecimal string (512 bits / 4 = 128 hex chars)
fn blake2b_impl(ctx: &Context) -> SqliteResult<Value> {
    let data = ctx.get_raw(0).as_bytes()?;
    let hash = Blake2b512::digest(data);
    Ok(Value::Text(hex::encode(hash)))
}

/// Implementation of `blake2s()` SQL function.
///
/// Computes BLAKE2s-256 hash (optimized for 8-32 bit platforms).
///
/// # SQL Signature
///
/// ```sql
/// blake2s(data BLOB/TEXT) -> TEXT
/// ```
///
/// # Output
///
/// Returns 64-character hexadecimal string (256 bits / 4 = 64 hex chars)
fn blake2s_impl(ctx: &Context) -> SqliteResult<Value> {
    let data = ctx.get_raw(0).as_bytes()?;
    let hash = Blake2s256::digest(data);
    Ok(Value::Text(hex::encode(hash)))
}

/// Implementation of `blake3()` SQL function.
///
/// Computes BLAKE3 hash using tree-based parallelizable algorithm.
///
/// # SQL Signature
///
/// ```sql
/// blake3(data BLOB/TEXT) -> TEXT
/// ```
///
/// # Performance
///
/// BLAKE3 is significantly faster than BLAKE2 and SHA-256, especially
/// on modern CPUs with SIMD support (AVX2, AVX-512, NEON).
///
/// # Output
///
/// Returns 64-character hexadecimal string (256 bits / 4 = 64 hex chars)
fn blake3_impl(ctx: &Context) -> SqliteResult<Value> {
    let data = ctx.get_raw(0).as_bytes()?;
    let hash = blake3::hash(data);
    Ok(Value::Text(hash.to_hex().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blake2b() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();

        let hash: String = conn
            .query_row("SELECT blake2b('hello world')", [], |row| row.get(0))
            .unwrap();

        // Expected BLAKE2b of "hello world"
        let expected = "021ced8799296ceca557832ab941a50b4a11f83478cf141f51f933f653ab9fbcc05a037cddbed06e309bf334942c4e58cdf1a46e237911ccd7fcf9787cbc7fd0";
        assert_eq!(hash, expected);
    }

    #[test]
    fn test_blake2s() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();

        let hash: String = conn
            .query_row("SELECT blake2s('hello world')", [], |row| row.get(0))
            .unwrap();

        // Expected BLAKE2s of "hello world"
        let expected = "9aec6806794561107e594b1f6a8a6b0c92a0cba9acf5e5e93cca06f781813b0b";
        assert_eq!(hash, expected);
    }

    #[test]
    fn test_blake3() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();

        let hash: String = conn
            .query_row("SELECT blake3('hello world')", [], |row| row.get(0))
            .unwrap();

        // Expected BLAKE3 of "hello world"
        let expected = "d74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24";
        assert_eq!(hash, expected);
    }
}
