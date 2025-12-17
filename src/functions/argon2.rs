//! Argon2id password hashing functions for SQLite.
//!
//! Argon2 is the winner of the Password Hashing Competition (2015) and is
//! the recommended algorithm for password storage in modern applications.
//!
//! # Algorithm Details
//!
//! This module uses **Argon2id**, a hybrid variant that combines:
//! - **Argon2d**: Resistant to GPU cracking attacks (data-dependent memory access)
//! - **Argon2i**: Resistant to side-channel attacks (data-independent memory access)
//!
//! # Security Parameters
//!
//! Default configuration (as of argon2 crate defaults):
//! - **Memory cost**: 19 MiB (19456 KB)
//! - **Time cost**: 2 iterations
//! - **Parallelism**: 1 thread
//! - **Salt**: 128-bit random salt (generated per hash)
//!
//! # Functions
//!
//! - `argon2_hash(password)` - Hash a password
//! - `argon2_verify(password, hash)` - Verify a password
//!
//! # Output Format
//!
//! Uses PHC string format:
//! ```text
//! $argon2id$v=19$m=19456,t=2,p=1$[salt]$[hash]
//!  │        │    │               │      │
//!  │        │    │               │      └─ Base64-encoded hash
//!  │        │    │               └──────── Base64-encoded salt
//!  │        │    └────────────────────── Parameters (memory, time, parallelism)
//!  │        └─────────────────────────── Algorithm version
//!  └──────────────────────────────────── Algorithm identifier
//! ```

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use rand::thread_rng;
use rusqlite::types::Value;
use rusqlite::{functions::Context, Connection, Result as SqliteResult};

/// Registers Argon2 functions with a SQLite connection.
///
/// # Functions Registered
///
/// - `argon2_hash(password TEXT) -> TEXT`
/// - `argon2_verify(password TEXT, hash TEXT) -> INTEGER`
///
/// # Example
///
/// ```rust,ignore
/// use rusqlite::Connection;
/// use sqlite_crypto_ext::functions::argon2;
///
/// let conn = Connection::open_in_memory()?;
/// argon2::register(&conn)?;
///
/// // Hash a password
/// let hash: String = conn.query_row(
///     "SELECT argon2_hash('my_password')",
///     [],
///     |row| row.get(0)
/// )?;
///
/// // Verify password
/// let valid: i64 = conn.query_row(
///     "SELECT argon2_verify('my_password', ?)",
///     [&hash],
///     |row| row.get(0)
/// )?;
/// assert_eq!(valid, 1);
/// ```
pub fn register(conn: &Connection) -> SqliteResult<()> {
    conn.create_scalar_function(
        "argon2_hash",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8,
        argon2_hash_impl,
    )?;

    conn.create_scalar_function(
        "argon2_verify",
        2,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8,
        argon2_verify_impl,
    )?;

    Ok(())
}

/// Implementation of `argon2_hash()` SQL function.
///
/// Hashes the input password using Argon2id with a randomly generated salt.
///
/// # SQL Signature
///
/// ```sql
/// argon2_hash(password TEXT) -> TEXT
/// ```
///
/// # Security Notes
///
/// - Each call generates a new random salt (non-deterministic)
/// - Uses cryptographically secure RNG (thread_rng)
/// - Salt is embedded in the returned hash string
/// - Default parameters balance security and performance
///
/// # Returns
///
/// PHC format string containing algorithm, version, parameters, salt, and hash.
fn argon2_hash_impl(ctx: &Context) -> SqliteResult<Value> {
    let password = ctx.get::<String>(0)?;
    let salt = SaltString::generate(&mut thread_rng());
    let argon2 = Argon2::default();

    match argon2.hash_password(password.as_bytes(), &salt) {
        Ok(hash) => Ok(Value::Text(hash.to_string())),
        Err(e) => Err(rusqlite::Error::UserFunctionError(
            format!("Argon2 hashing error: {}", e).into(),
        )),
    }
}

/// Implementation of `argon2_verify()` SQL function.
///
/// Verifies a password against an Argon2 hash string.
///
/// # SQL Signature
///
/// ```sql
/// argon2_verify(password TEXT, hash TEXT) -> INTEGER
/// ```
///
/// # Process
///
/// 1. Parse PHC string to extract algorithm, version, parameters, and salt
/// 2. Hash the provided password using extracted parameters and salt
/// 3. Compare the computed hash with the stored hash
/// 4. Return 1 (true) if match, 0 (false) otherwise
///
/// # Returns
///
/// - `1` if password is valid
/// - `0` if password is invalid or hash is malformed
fn argon2_verify_impl(ctx: &Context) -> SqliteResult<Value> {
    let password = ctx.get::<String>(0)?;
    let hash_str = ctx.get::<String>(1)?;

    let parsed_hash = match PasswordHash::new(&hash_str) {
        Ok(h) => h,
        Err(e) => {
            return Err(rusqlite::Error::UserFunctionError(
                format!("Invalid Argon2 hash: {}", e).into(),
            ))
        }
    };

    let argon2 = Argon2::default();
    let valid = argon2
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok();

    Ok(Value::Integer(if valid { 1 } else { 0 }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2_functions() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();

        let password = "test_password_123";

        // Test hashing
        let hash: String = conn
            .query_row("SELECT argon2_hash(?)", [password], |row| row.get(0))
            .unwrap();

        assert!(hash.starts_with("$argon2"));

        // Test verification - correct password
        let valid: i64 = conn
            .query_row("SELECT argon2_verify(?, ?)", [password, &hash], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(valid, 1);

        // Test verification - wrong password
        let invalid: i64 = conn
            .query_row(
                "SELECT argon2_verify(?, ?)",
                ["wrong_password", &hash],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(invalid, 0);
    }
}
