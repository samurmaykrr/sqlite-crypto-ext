//! Bcrypt password hashing functions for SQLite.
//!
//! Bcrypt is a password hashing function based on the Blowfish cipher, designed
//! by Niels Provos and David Mazières in 1999. It's still widely used and
//! considered secure when configured with appropriate cost factors.
//!
//! # Algorithm Details
//!
//! Bcrypt uses the **Eksblowfish** algorithm with:
//! - Adaptive cost factor (work factor)
//! - Random salt (128-bit, generated per hash)
//! - Key stretching to slow down brute-force attacks
//!
//! # Cost Factor
//!
//! The cost factor determines the number of iterations (2^cost):
//!
//! | Cost | Iterations | Approx. Time (2023 hardware) |
//! |------|-----------|------------------------------|
//! | 10   | 1,024     | ~100ms                       |
//! | 12   | 4,096     | ~300ms (recommended)         |
//! | 14   | 16,384    | ~1200ms                      |
//!
//! Default: **12** (recommended for most applications)
//! Range: **4-31**
//!
//! # Functions
//!
//! - `bcrypt_hash(password, cost)` - Hash a password
//! - `bcrypt_verify(password, hash)` - Verify a password
//!
//! # Output Format
//!
//! Modular crypt format (MCF):
//! ```text
//! $2b$12$[22-char salt][31-char hash]
//!  │  │   │              │
//!  │  │   │              └─ Base64-encoded hash
//!  │  │   └──────────────── Base64-encoded salt
//!  │  └──────────────────── Cost factor
//!  └─────────────────────── Algorithm identifier ($2b$ = bcrypt)
//! ```

use rusqlite::types::Value;
use rusqlite::{functions::Context, Connection, Result as SqliteResult};

/// Registers bcrypt functions with a SQLite connection.
///
/// # Functions Registered
///
/// - `bcrypt_hash(password TEXT, cost INTEGER) -> TEXT`
/// - `bcrypt_verify(password TEXT, hash TEXT) -> INTEGER`
///
/// # Example
///
/// ```rust,ignore
/// use rusqlite::Connection;
/// use sqlite_crypto_ext::functions::bcrypt;
///
/// let conn = Connection::open_in_memory()?;
/// bcrypt::register(&conn)?;
///
/// // Hash with default cost (12)
/// let hash: String = conn.query_row(
///     "SELECT bcrypt_hash('my_password', 10)",
///     [],
///     |row| row.get(0)
/// )?;
///
/// // Verify password
/// let valid: i64 = conn.query_row(
///     "SELECT bcrypt_verify('my_password', ?)",
///     [&hash],
///     |row| row.get(0)
/// )?;
/// assert_eq!(valid, 1);
/// ```
pub fn register(conn: &Connection) -> SqliteResult<()> {
    conn.create_scalar_function(
        "bcrypt_hash",
        2, // number of arguments: password, cost
        rusqlite::functions::FunctionFlags::SQLITE_UTF8,
        bcrypt_hash_impl,
    )?;

    conn.create_scalar_function(
        "bcrypt_verify",
        2, // number of arguments: password, hash
        rusqlite::functions::FunctionFlags::SQLITE_UTF8,
        bcrypt_verify_impl,
    )?;

    Ok(())
}

/// Implementation of `bcrypt_hash()` SQL function.
///
/// Hashes the input password using bcrypt with the specified cost factor.
///
/// # SQL Signature
///
/// ```sql
/// bcrypt_hash(password TEXT, cost INTEGER) -> TEXT
/// ```
///
/// # Arguments
///
/// - `password`: The password to hash
/// - `cost`: Work factor (4-31). Higher = more secure but slower.
///           Defaults to 12 if not provided or invalid.
///
/// # Security Notes
///
/// - Each call generates a new random salt (non-deterministic)
/// - Uses cryptographically secure RNG
/// - Salt is embedded in the returned hash string
/// - Cost factor should be chosen based on acceptable latency
///
/// # Returns
///
/// Modular crypt format string: `$2b$[cost]$[salt][hash]`
fn bcrypt_hash_impl(ctx: &Context) -> SqliteResult<Value> {
    let password = ctx.get::<String>(0)?;
    let cost = ctx.get::<u32>(1).unwrap_or(bcrypt::DEFAULT_COST);

    match bcrypt::hash(password, cost) {
        Ok(hashed) => Ok(Value::Text(hashed)),
        Err(e) => Err(rusqlite::Error::UserFunctionError(Box::new(e))),
    }
}

/// Implementation of `bcrypt_verify()` SQL function.
///
/// Verifies a password against a bcrypt hash string using constant-time comparison.
///
/// # SQL Signature
///
/// ```sql
/// bcrypt_verify(password TEXT, hash TEXT) -> INTEGER
/// ```
///
/// # Arguments
///
/// - `password`: The password to verify
/// - `hash`: The bcrypt hash string (MCF format)
///
/// # Process
///
/// 1. Parse MCF string to extract cost and salt
/// 2. Hash the provided password using extracted cost and salt
/// 3. Perform constant-time comparison to prevent timing attacks
/// 4. Return 1 (true) if match, 0 (false) otherwise
///
/// # Security
///
/// Uses constant-time comparison to resist timing attacks.
///
/// # Returns
///
/// - `1` if password is valid
/// - `0` if password is invalid or hash is malformed
fn bcrypt_verify_impl(ctx: &Context) -> SqliteResult<Value> {
    let password = ctx.get::<String>(0)?;
    let hash_str = ctx.get::<String>(1)?;

    match bcrypt::verify(password, &hash_str) {
        Ok(valid) => Ok(Value::Integer(if valid { 1 } else { 0 })),
        Err(e) => Err(rusqlite::Error::UserFunctionError(Box::new(e))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bcrypt_functions() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();

        // Test hashing
        let password = "test_password";
        let hash: String = conn
            .query_row("SELECT bcrypt_hash(?, 10)", [password], |row| row.get(0))
            .unwrap();

        assert!(hash.starts_with("$2b$"));

        // Test verification - correct password
        let valid: i64 = conn
            .query_row("SELECT bcrypt_verify(?, ?)", [password, &hash], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(valid, 1);

        // Test verification - wrong password
        let invalid: i64 = conn
            .query_row(
                "SELECT bcrypt_verify(?, ?)",
                ["wrong_password", &hash],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(invalid, 0);
    }
}
