//! Cryptographic function modules using rusqlite wrapper.
//!
//! This module organizes cryptographic functions into logical categories.
//! Each submodule provides registration functions that can be called when
//! using rusqlite's Connection wrapper (as opposed to raw FFI).
//!
//! # Module Organization
//!
//! ```text
//! functions/
//! ├── argon2      → Argon2id password hashing
//! ├── bcrypt      → Bcrypt password hashing  
//! ├── blake       → BLAKE2b, BLAKE2s, BLAKE3
//! ├── encoding    → Hex and Base64 encoding/decoding
//! ├── sha2        → SHA-256, SHA-384, SHA-512
//! └── sha3        → SHA3-256, SHA3-384, SHA3-512
//! ```
//!
//! # Usage Pattern
//!
//! Each module provides a `register()` function:
//!
//! ```rust,ignore
//! use rusqlite::Connection;
//! use sqlite_crypto_ext::functions::sha2;
//!
//! let conn = Connection::open_in_memory()?;
//! sha2::register(&conn)?;
//!
//! // Now SHA-2 functions are available
//! let hash: String = conn.query_row(
//!     "SELECT sha256('hello')",
//!     [],
//!     |row| row.get(0)
//! )?;
//! ```
//!
//! # Note
//!
//! These modules use rusqlite's high-level API and are separate from
//! the raw FFI implementation in `lib.rs`. They're primarily useful
//! for testing and applications that embed SQLite via rusqlite.

/// Argon2id password hashing functions.
pub mod argon2;

/// Bcrypt password hashing functions.
pub mod bcrypt;

/// BLAKE family hash functions (BLAKE2b, BLAKE2s, BLAKE3).
pub mod blake;

/// Encoding utility functions (hex, base64).
pub mod encoding;

/// SHA-2 family hash functions (SHA-256, SHA-384, SHA-512).
pub mod sha2;

/// SHA-3 family hash functions (SHA3-256, SHA3-384, SHA3-512).
pub mod sha3;
