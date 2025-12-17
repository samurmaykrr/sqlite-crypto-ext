//! SHA-3 family cryptographic hash functions for SQLite.
//!
//! SHA-3 (Secure Hash Algorithm 3) is the latest member of the Secure Hash Algorithm
//! family, standardized by NIST in 2015. It's based on the Keccak algorithm, which
//! won the SHA-3 competition.
//!
//! # History
//!
//! ```text
//! 2007: NIST announces SHA-3 competition
//! 2008-2012: Multiple rounds of evaluation
//! 2012: Keccak selected as winner
//! 2015: SHA-3 standardized (FIPS 202)
//! ```
//!
//! # Algorithm: Keccak Sponge Construction
//!
//! SHA-3 uses a fundamentally different construction than SHA-2:
//!
//! ```text
//! SHA-2: Merkle-Damgård construction
//! SHA-3: Sponge construction (Keccak)
//!
//! Sponge Function:
//! Input → Absorbing Phase → Squeezing Phase → Output
//!          (permutation f)    (extract bits)
//! ```
//!
//! # Variants
//!
//! | Algorithm  | Output  | Security Level  | Use Case           |
//! |------------|---------|-----------------|-------------------|
//! | SHA3-224   | 224-bit | 112-bit        | Compatibility      |
//! | SHA3-256   | 256-bit | 128-bit        | General purpose    |
//! | SHA3-384   | 384-bit | 192-bit        | High security      |
//! | SHA3-512   | 512-bit | 256-bit        | Maximum security   |
//!
//! # SHA-2 vs SHA-3
//!
//! - **Design**: SHA-2 uses Merkle-Damgård, SHA-3 uses Keccak sponge
//! - **Security**: Both considered secure, SHA-3 provides alternative design
//! - **Performance**: SHA-2 generally faster in software, SHA-3 better in hardware
//! - **Flexibility**: SHA-3 can produce variable-length output
//!
//! # Functions
//!
//! - `sha3_256(data)` - SHA3-256 hash (256-bit output)
//! - `sha3_384(data)` - SHA3-384 hash (384-bit output)
//! - `sha3_512(data)` - SHA3-512 hash (512-bit output)

use rusqlite::types::Value;
use rusqlite::{functions::Context, Connection, Result as SqliteResult};
use sha3::{Digest, Sha3_256, Sha3_384, Sha3_512};

/// Registers SHA-3 family hash functions with a SQLite connection.
///
/// # Functions Registered
///
/// - `sha3_256(data BLOB/TEXT) -> TEXT` (64 hex chars)
/// - `sha3_384(data BLOB/TEXT) -> TEXT` (96 hex chars)
/// - `sha3_512(data BLOB/TEXT) -> TEXT` (128 hex chars)
///
/// All functions are marked as DETERMINISTIC.
///
/// # Example
///
/// ```rust,ignore
/// use rusqlite::Connection;
/// use sqlite_crypto_ext::functions::sha3;
///
/// let conn = Connection::open_in_memory()?;
/// sha3::register(&conn)?;
///
/// // SHA3-256
/// let hash: String = conn.query_row(
///     "SELECT sha3_256('hello world')",
///     [],
///     |row| row.get(0)
/// )?;
///
/// // SHA3-512 (maximum security)
/// let hash: String = conn.query_row(
///     "SELECT sha3_512('sensitive data')",
///     [],
///     |row| row.get(0)
/// )?;
/// ```
pub fn register(conn: &Connection) -> SqliteResult<()> {
    conn.create_scalar_function(
        "sha3_256",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        sha3_256_impl,
    )?;

    conn.create_scalar_function(
        "sha3_384",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        sha3_384_impl,
    )?;

    conn.create_scalar_function(
        "sha3_512",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        sha3_512_impl,
    )?;

    Ok(())
}

/// Implementation of `sha3_256()` SQL function.
///
/// Computes SHA3-256 hash using Keccak sponge construction (256-bit output).
///
/// # SQL Signature
///
/// ```sql
/// sha3_256(data BLOB/TEXT) -> TEXT
/// ```
///
/// # Output
///
/// Returns 64-character hexadecimal string (256 bits / 4 = 64 hex chars)
///
/// # Example Output
///
/// ```text
/// sha3_256('hello world')
/// → 644bcc7e564373040999aac89e7622f3ca71fba1d972fd94a31c3bfbf24e3938
/// ```
fn sha3_256_impl(ctx: &Context) -> SqliteResult<Value> {
    let data = ctx.get_raw(0).as_bytes()?;
    let hash = Sha3_256::digest(data);
    Ok(Value::Text(hex::encode(hash)))
}

/// Implementation of `sha3_384()` SQL function.
///
/// Computes SHA3-384 hash using Keccak sponge construction (384-bit output).
///
/// # SQL Signature
///
/// ```sql
/// sha3_384(data BLOB/TEXT) -> TEXT
/// ```
///
/// # Output
///
/// Returns 96-character hexadecimal string (384 bits / 4 = 96 hex chars)
///
/// # Use Case
///
/// Provides higher security margin than SHA3-256 for applications
/// requiring 192-bit collision resistance.
fn sha3_384_impl(ctx: &Context) -> SqliteResult<Value> {
    let data = ctx.get_raw(0).as_bytes()?;
    let hash = Sha3_384::digest(data);
    Ok(Value::Text(hex::encode(hash)))
}

/// Implementation of `sha3_512()` SQL function.
///
/// Computes SHA3-512 hash using Keccak sponge construction (512-bit output).
///
/// # SQL Signature
///
/// ```sql
/// sha3_512(data BLOB/TEXT) -> TEXT
/// ```
///
/// # Output
///
/// Returns 128-character hexadecimal string (512 bits / 4 = 128 hex chars)
///
/// # Use Case
///
/// Provides maximum security level (256-bit collision resistance) and
/// is suitable for long-term security requirements.
fn sha3_512_impl(ctx: &Context) -> SqliteResult<Value> {
    let data = ctx.get_raw(0).as_bytes()?;
    let hash = Sha3_512::digest(data);
    Ok(Value::Text(hex::encode(hash)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha3_256() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();

        let hash: String = conn
            .query_row("SELECT sha3_256('hello world')", [], |row| row.get(0))
            .unwrap();

        // Expected SHA3-256 of "hello world"
        let expected = "644bcc7e564373040999aac89e7622f3ca71fba1d972fd94a31c3bfbf24e3938";
        assert_eq!(hash, expected);
    }

    #[test]
    fn test_sha3_384() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();

        let hash: String = conn
            .query_row("SELECT sha3_384('hello world')", [], |row| row.get(0))
            .unwrap();

        // Expected SHA3-384 of "hello world"
        let expected = "83bff28dde1b1bf5810071c6643c08e5b05bdb836effd70b403ea8ea0a634dc4997eb1053aa3593f590f9c63630dd90b";
        assert_eq!(hash, expected);
    }

    #[test]
    fn test_sha3_512() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();

        let hash: String = conn
            .query_row("SELECT sha3_512('hello world')", [], |row| row.get(0))
            .unwrap();

        // Expected SHA3-512 of "hello world"
        let expected = "840006653e9ac9e95117a15c915caab81662918e925de9e004f774ff82d7079a40d4d27b1b372657c61d46d470304c88c788b3a4527ad074d1dccbee5dbaa99a";
        assert_eq!(hash, expected);
    }
}
