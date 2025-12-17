//! SQLite Cryptographic Functions Extension
//!
//! This library provides a SQLite extension that adds cryptographic hashing functions
//! including bcrypt, SHA-2, SHA-3, BLAKE2, BLAKE3, Argon2, and encoding utilities.
//!
//! # Architecture Overview
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │                    SQLite Database Engine                    │
//! └───────────────────────┬─────────────────────────────────────┘
//!                         │
//!                         │ Extension API
//!                         │
//! ┌───────────────────────▼─────────────────────────────────────┐
//! │         sqlite3_sqlitecryptoext_init (Entry Point)          │
//! │  • Registers all cryptographic functions with SQLite        │
//! │  • Sets function flags (UTF8, DETERMINISTIC)                │
//! └──────┬──────────────────────────────────────────────────────┘
//!        │
//!        ├─► SHA-2 Family   (sha256, sha384, sha512)
//!        ├─► SHA-3 Family   (sha3_256, sha3_384, sha3_512)
//!        ├─► BLAKE Family   (blake2b, blake2s, blake3)
//!        ├─► Password Hash  (bcrypt_hash, bcrypt_verify)
//!        ├─► Password Hash  (argon2_hash, argon2_verify)
//!        └─► Encoding Utils (hex_encode, hex_decode, base64_encode, base64_decode)
//! ```
//!
//! # Available Functions
//!
//! ## Cryptographic Hash Functions
//!
//! All hash functions accept a single text/blob argument and return a hexadecimal string.
//!
//! - **SHA-2 Family**: `sha256(data)`, `sha384(data)`, `sha512(data)`
//! - **SHA-3 Family**: `sha3_256(data)`, `sha3_384(data)`, `sha3_512(data)`
//! - **BLAKE Family**: `blake2b(data)`, `blake2s(data)`, `blake3(data)`
//!
//! ## Password Hashing Functions
//!
//! - `bcrypt_hash(password, [cost])` - Hash password with bcrypt (default cost: 12)
//! - `bcrypt_verify(password, hash)` - Verify password against bcrypt hash
//! - `argon2_hash(password)` - Hash password with Argon2id
//! - `argon2_verify(password, hash)` - Verify password against Argon2 hash
//!
//! ## Encoding Utilities
//!
//! - `hex_encode(data)` - Encode bytes to hexadecimal string
//! - `hex_decode(hex_string)` - Decode hexadecimal string to bytes
//! - `base64_encode(data)` - Encode bytes to base64 string
//! - `base64_decode(base64_string)` - Decode base64 string to bytes
//!
//! # Usage Example
//!
//! ```sql
//! -- Load the extension
//! .load ./libsqlite_crypto_ext
//!
//! -- Hash data using SHA-256
//! SELECT sha256('hello world');
//! -- Result: b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9
//!
//! -- Hash password with bcrypt
//! SELECT bcrypt_hash('my_password', 10);
//! -- Result: $2b$10$...
//!
//! -- Verify password
//! SELECT bcrypt_verify('my_password', '$2b$10$...');
//! -- Result: 1 (true) or 0 (false)
//! ```

use sqlite_loadable::prelude::*;
use sqlite_loadable::{api, define_scalar_function, Result};

use sha2::{Digest as Sha2Digest, Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};
use blake2::{Blake2b512, Blake2s256};
use blake3::Hasher as Blake3Hasher;
use bcrypt::{hash, verify, DEFAULT_COST};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use rand::rngs::OsRng;

// SHA-2 Functions

/// Computes SHA-256 hash of input data.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing single text/blob argument
///
/// # Returns
/// Hexadecimal string representation of the SHA-256 hash (64 characters)
fn sha256_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let data = api::value_text(values.first().ok_or("missing argument")?)?;
    let hash = Sha256::digest(data.as_bytes());
    api::result_text(context, hex::encode(hash))?;
    Ok(())
}

/// Computes SHA-384 hash of input data.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing single text/blob argument
///
/// # Returns
/// Hexadecimal string representation of the SHA-384 hash (96 characters)
fn sha384_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let data = api::value_text(values.first().ok_or("missing argument")?)?;
    let hash = Sha384::digest(data.as_bytes());
    api::result_text(context, hex::encode(hash))?;
    Ok(())
}

/// Computes SHA-512 hash of input data.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing single text/blob argument
///
/// # Returns
/// Hexadecimal string representation of the SHA-512 hash (128 characters)
fn sha512_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let data = api::value_text(values.first().ok_or("missing argument")?)?;
    let hash = Sha512::digest(data.as_bytes());
    api::result_text(context, hex::encode(hash))?;
    Ok(())
}

// SHA-3 Functions

/// Computes SHA3-256 hash of input data using the Keccak algorithm.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing single text/blob argument
///
/// # Returns
/// Hexadecimal string representation of the SHA3-256 hash (64 characters)
fn sha3_256_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let data = api::value_text(values.first().ok_or("missing argument")?)?;
    let hash = Sha3_256::digest(data.as_bytes());
    api::result_text(context, hex::encode(hash))?;
    Ok(())
}

/// Computes SHA3-384 hash of input data using the Keccak algorithm.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing single text/blob argument
///
/// # Returns
/// Hexadecimal string representation of the SHA3-384 hash (96 characters)
fn sha3_384_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let data = api::value_text(values.first().ok_or("missing argument")?)?;
    let hash = Sha3_384::digest(data.as_bytes());
    api::result_text(context, hex::encode(hash))?;
    Ok(())
}

/// Computes SHA3-512 hash of input data using the Keccak algorithm.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing single text/blob argument
///
/// # Returns
/// Hexadecimal string representation of the SHA3-512 hash (128 characters)
fn sha3_512_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let data = api::value_text(values.first().ok_or("missing argument")?)?;
    let hash = Sha3_512::digest(data.as_bytes());
    api::result_text(context, hex::encode(hash))?;
    Ok(())
}

// BLAKE Functions

/// Computes BLAKE2b-512 hash of input data.
///
/// BLAKE2b is optimized for 64-bit platforms and produces a 512-bit hash.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing single text/blob argument
///
/// # Returns
/// Hexadecimal string representation of the BLAKE2b hash (128 characters)
fn blake2b_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let data = api::value_text(values.first().ok_or("missing argument")?)?;
    let hash = Blake2b512::digest(data.as_bytes());
    api::result_text(context, hex::encode(hash))?;
    Ok(())
}

/// Computes BLAKE2s-256 hash of input data.
///
/// BLAKE2s is optimized for 8-32 bit platforms and produces a 256-bit hash.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing single text/blob argument
///
/// # Returns
/// Hexadecimal string representation of the BLAKE2s hash (64 characters)
fn blake2s_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let data = api::value_text(values.first().ok_or("missing argument")?)?;
    let hash = Blake2s256::digest(data.as_bytes());
    api::result_text(context, hex::encode(hash))?;
    Ok(())
}

/// Computes BLAKE3 hash of input data.
///
/// BLAKE3 is a high-performance cryptographic hash function that is faster than
/// both BLAKE2 and SHA-256, while providing better security margins.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing single text/blob argument
///
/// # Returns
/// Hexadecimal string representation of the BLAKE3 hash (64 characters)
fn blake3_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let data = api::value_text(values.first().ok_or("missing argument")?)?;
    let hash = Blake3Hasher::new().update(data.as_bytes()).finalize();
    api::result_text(context, hex::encode(hash.as_bytes()))?;
    Ok(())
}

// Bcrypt Functions

/// Hashes a password using bcrypt with configurable cost factor.
///
/// Bcrypt is a password hashing function designed to be computationally expensive
/// to resist brute-force attacks. Each hash includes a random salt.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing:
///   - `values[0]`: password (text)
///   - `values[1]`: cost factor (integer, optional, default: 12)
///
/// # Cost Factor
/// The cost factor determines how many iterations to perform. Higher values are
/// more secure but slower. Range: 4-31. Default: 12. Each increment doubles the time.
///
/// # Returns
/// Bcrypt hash string in modular crypt format: `$2b$[cost]$[salt][hash]`
///
/// # Note
/// This function is NOT deterministic due to random salt generation.
fn bcrypt_hash_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let password = api::value_text(values.first().ok_or("missing password argument")?)?;
    let cost = if values.len() > 1 {
        api::value_int(values.get(1).unwrap()) as u32
    } else {
        DEFAULT_COST
    };
    
    match hash(password, cost) {
        Ok(hashed) => api::result_text(context, hashed)?,
        Err(_) => api::result_error(context, "bcrypt hash failed")?,
    }
    Ok(())
}

/// Verifies a password against a bcrypt hash.
///
/// Performs constant-time comparison to prevent timing attacks.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing:
///   - `values[0]`: password to verify (text)
///   - `values[1]`: bcrypt hash string (text)
///
/// # Returns
/// Boolean (1 for valid, 0 for invalid)
fn bcrypt_verify_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let password = api::value_text(values.first().ok_or("missing password")?)?;
    let hash_str = api::value_text(values.get(1).ok_or("missing hash")?)?;
    
    match verify(password, hash_str) {
        Ok(valid) => api::result_bool(context, valid),
        Err(_) => api::result_bool(context, false),
    }
    Ok(())
}

// Argon2 Functions

/// Hashes a password using Argon2id algorithm.
///
/// Argon2 is the winner of the Password Hashing Competition (2015) and is
/// recommended for password storage. Argon2id is a hybrid version that combines
/// resistance to both side-channel attacks and GPU cracking attacks.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing:
///   - `values[0]`: password (text)
///
/// # Algorithm Details
/// Uses Argon2id with default parameters:
/// - Memory cost: 19 MiB
/// - Time cost: 2 iterations
/// - Parallelism: 1 thread
///
/// # Returns
/// Argon2 hash string in PHC format: `$argon2id$v=19$m=...,t=...,p=...$[salt]$[hash]`
///
/// # Note
/// This function is NOT deterministic due to random salt generation.
fn argon2_hash_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let password = api::value_text(values.first().ok_or("missing password")?)?;
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    
    match argon2.hash_password(password.as_bytes(), &salt) {
        Ok(hash) => api::result_text(context, hash.to_string())?,
        Err(_) => api::result_error(context, "argon2 hash failed")?,
    }
    Ok(())
}

/// Verifies a password against an Argon2 hash.
///
/// Extracts parameters from the hash string and performs verification.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing:
///   - `values[0]`: password to verify (text)
///   - `values[1]`: Argon2 hash string in PHC format (text)
///
/// # Returns
/// Boolean (1 for valid, 0 for invalid)
fn argon2_verify_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let password = api::value_text(values.first().ok_or("missing password")?)?;
    let hash_str = api::value_text(values.get(1).ok_or("missing hash")?)?;
    
    let parsed_hash = match PasswordHash::new(hash_str) {
        Ok(h) => h,
        Err(_) => {
            api::result_bool(context, false);
            return Ok(());
        }
    };
    
    let argon2 = Argon2::default();
    let valid = argon2.verify_password(password.as_bytes(), &parsed_hash).is_ok();
    api::result_bool(context, valid);
    Ok(())
}

// Encoding Functions

/// Encodes binary data to hexadecimal string.
///
/// Converts each byte to two hexadecimal characters (0-9, a-f).
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing single blob/text argument
///
/// # Returns
/// Hexadecimal string (lowercase)
fn hex_encode_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let data = api::value_blob(values.first().ok_or("missing argument")?);
    api::result_text(context, hex::encode(data))?;
    Ok(())
}

/// Decodes hexadecimal string to binary data.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing hexadecimal string
///
/// # Returns
/// Decoded binary data as blob
///
/// # Errors
/// Returns error for invalid hexadecimal characters or odd-length strings
fn hex_decode_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    let data = api::value_text(values.first().ok_or("missing argument")?)?;
    match hex::decode(data) {
        Ok(decoded) => api::result_blob(context, &decoded),
        Err(_) => api::result_error(context, "invalid hex string")?,
    }
    Ok(())
}

/// Encodes binary data to Base64 string.
///
/// Uses standard Base64 encoding (RFC 4648) with padding.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing single blob/text argument
///
/// # Returns
/// Base64 encoded string
fn base64_encode_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    use base64::Engine;
    let data = api::value_blob(values.first().ok_or("missing argument")?);
    api::result_text(context, base64::engine::general_purpose::STANDARD.encode(data))?;
    Ok(())
}

/// Decodes Base64 string to binary data.
///
/// # Arguments
/// * `context` - SQLite function context for returning result
/// * `values` - Array containing Base64 string
///
/// # Returns
/// Decoded binary data as blob
///
/// # Errors
/// Returns error for invalid Base64 characters or incorrect padding
fn base64_decode_func(context: *mut sqlite3_context, values: &[*mut sqlite3_value]) -> Result<()> {
    use base64::Engine;
    let data = api::value_text(values.first().ok_or("missing argument")?)?;
    match base64::engine::general_purpose::STANDARD.decode(data) {
        Ok(decoded) => api::result_blob(context, &decoded),
        Err(_) => api::result_error(context, "invalid base64 string")?,
    }
    Ok(())
}

/// SQLite extension entry point.
///
/// This function is automatically called by SQLite when the extension is loaded.
/// It registers all cryptographic functions with the database connection.
///
/// # Function Registration Flow
///
/// ```text
/// sqlite3_load_extension()
///          ↓
/// sqlite3_sqlitecryptoext_init()
///          ↓
///    ┌─────┴──────┐
///    │  Register  │
///    │ Functions  │
///    └─────┬──────┘
///          ↓
///   ┌──────────────┐
///   │ Set Flags:   │
///   │ • UTF8       │
///   │ • DETERMINIS │ (for hash functions)
///   │   TIC        │
///   └──────────────┘
/// ```
///
/// # Arguments
/// * `db` - Raw pointer to SQLite database connection
///
/// # Returns
/// `Ok(())` if all functions registered successfully, `Err` otherwise
///
/// # Safety
/// This function is marked as the SQLite entry point and will be called by
/// SQLite's dynamic loader. The `db` pointer must be valid.
#[sqlite_entrypoint]
pub fn sqlite3_sqlitecryptoext_init(db: *mut sqlite3) -> Result<()> {
    let flags = FunctionFlags::UTF8 | FunctionFlags::DETERMINISTIC;
    
    // SHA-2
    define_scalar_function(db, "sha256", 1, sha256_func, flags)?;
    define_scalar_function(db, "sha384", 1, sha384_func, flags)?;
    define_scalar_function(db, "sha512", 1, sha512_func, flags)?;
    
    // SHA-3
    define_scalar_function(db, "sha3_256", 1, sha3_256_func, flags)?;
    define_scalar_function(db, "sha3_384", 1, sha3_384_func, flags)?;
    define_scalar_function(db, "sha3_512", 1, sha3_512_func, flags)?;
    
    // BLAKE
    define_scalar_function(db, "blake2b", 1, blake2b_func, flags)?;
    define_scalar_function(db, "blake2s", 1, blake2s_func, flags)?;
    define_scalar_function(db, "blake3", 1, blake3_func, flags)?;
    
    // Bcrypt (not deterministic due to random salt)
    define_scalar_function(db, "bcrypt_hash", -1, bcrypt_hash_func, FunctionFlags::UTF8)?;
    define_scalar_function(db, "bcrypt_verify", 2, bcrypt_verify_func, flags)?;
    
    // Argon2 (not deterministic due to random salt)
    define_scalar_function(db, "argon2_hash", 1, argon2_hash_func, FunctionFlags::UTF8)?;
    define_scalar_function(db, "argon2_verify", 2, argon2_verify_func, flags)?;
    
    // Encoding
    define_scalar_function(db, "hex_encode", 1, hex_encode_func, flags)?;
    define_scalar_function(db, "hex_decode", 1, hex_decode_func, flags)?;
    define_scalar_function(db, "base64_encode", 1, base64_encode_func, flags)?;
    define_scalar_function(db, "base64_decode", 1, base64_decode_func, flags)?;
    
    Ok(())
}
