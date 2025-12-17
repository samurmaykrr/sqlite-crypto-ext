//! Integration tests for the SQLite crypto extension.
//!
//! These tests load the compiled extension dynamically to verify functionality.

use rusqlite::{Connection, Result};

fn setup_connection() -> Result<Connection> {
    let conn = Connection::open_in_memory()?;
    
    // Determine the extension file based on the platform
    #[cfg(target_os = "macos")]
    let ext_path = "./target/debug/libsqlite_crypto_ext.dylib";
    
    #[cfg(target_os = "linux")]
    let ext_path = "./target/debug/libsqlite_crypto_ext.so";
    
    #[cfg(target_os = "windows")]
    let ext_path = "./target/debug/sqlite_crypto_ext.dll";
    
    // Load the extension
    unsafe {
        conn.load_extension_enable()?;
        conn.load_extension(ext_path, None)?;
        conn.load_extension_disable()?;
    }
    
    Ok(conn)
}

#[test]
fn test_bcrypt_hash_and_verify() -> Result<()> {
    let conn = setup_connection()?;

    // Hash password
    let password = "super_secret_password";
    let hash: String = conn.query_row("SELECT bcrypt_hash(?, 10)", [password], |row| row.get(0))?;

    assert!(hash.starts_with("$2b$"));

    // Verify correct password
    let valid: i64 = conn.query_row("SELECT bcrypt_verify(?, ?)", [password, &hash], |row| {
        row.get(0)
    })?;
    assert_eq!(valid, 1);

    // Verify incorrect password
    let invalid: i64 = conn.query_row(
        "SELECT bcrypt_verify(?, ?)",
        ["wrong_password", &hash],
        |row| row.get(0),
    )?;
    assert_eq!(invalid, 0);

    Ok(())
}

#[test]
fn test_sha256() -> Result<()> {
    let conn = setup_connection()?;

    let hash: String = conn.query_row("SELECT sha256('hello world')", [], |row| row.get(0))?;

    // Expected SHA-256 of "hello world"
    let expected = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
    assert_eq!(hash, expected);

    Ok(())
}

#[test]
fn test_sha384() -> Result<()> {
    let conn = setup_connection()?;

    let hash: String = conn.query_row("SELECT sha384('hello world')", [], |row| row.get(0))?;

    // Expected SHA-384 of "hello world"
    let expected = "fdbd8e75a67f29f701a4e040385e2e23986303ea10239211af907fcbb83578b3e417cb71ce646efd0819dd8c088de1bd";
    assert_eq!(hash, expected);

    Ok(())
}

#[test]
fn test_sha512() -> Result<()> {
    let conn = setup_connection()?;

    let hash: String = conn.query_row("SELECT sha512('hello world')", [], |row| row.get(0))?;

    // Expected SHA-512 of "hello world"
    let expected = "309ecc489c12d6eb4cc40f50c902f2b4d0ed77ee511a7c7a9bcd3ca86d4cd86f989dd35bc5ff499670da34255b45b0cfd830e81f605dcf7dc5542e93ae9cd76f";
    assert_eq!(hash, expected);

    Ok(())
}

#[test]
fn test_sha3_256() -> Result<()> {
    let conn = setup_connection()?;

    let hash: String = conn.query_row("SELECT sha3_256('hello world')", [], |row| row.get(0))?;

    // Expected SHA3-256 of "hello world"
    let expected = "644bcc7e564373040999aac89e7622f3ca71fba1d972fd94a31c3bfbf24e3938";
    assert_eq!(hash, expected);

    Ok(())
}

#[test]
fn test_blake2b() -> Result<()> {
    let conn = setup_connection()?;

    let hash: String = conn.query_row("SELECT blake2b('hello world')", [], |row| row.get(0))?;

    // Expected BLAKE2b of "hello world"
    let expected = "021ced8799296ceca557832ab941a50b4a11f83478cf141f51f933f653ab9fbcc05a037cddbed06e309bf334942c4e58cdf1a46e237911ccd7fcf9787cbc7fd0";
    assert_eq!(hash, expected);

    Ok(())
}

#[test]
fn test_blake3() -> Result<()> {
    let conn = setup_connection()?;

    let hash: String = conn.query_row("SELECT blake3('hello world')", [], |row| row.get(0))?;

    // Expected BLAKE3 of "hello world"
    let expected = "d74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24";
    assert_eq!(hash, expected);

    Ok(())
}

#[test]
fn test_argon2() -> Result<()> {
    let conn = setup_connection()?;

    let password = "test_password_123";
    let hash: String = conn.query_row("SELECT argon2_hash(?)", [password], |row| row.get(0))?;

    assert!(hash.starts_with("$argon2"));

    // Verify password
    let valid: i64 = conn.query_row("SELECT argon2_verify(?, ?)", [password, &hash], |row| {
        row.get(0)
    })?;
    assert_eq!(valid, 1);

    Ok(())
}

#[test]
fn test_hex_encoding() -> Result<()> {
    let conn = setup_connection()?;

    // Test encoding
    let encoded: String = conn.query_row("SELECT hex_encode('hello')", [], |row| row.get(0))?;
    assert_eq!(encoded, "68656c6c6f");

    // Test decoding
    let decoded: Vec<u8> =
        conn.query_row("SELECT hex_decode('68656c6c6f')", [], |row| row.get(0))?;
    assert_eq!(decoded, b"hello");

    Ok(())
}

#[test]
fn test_base64_encoding() -> Result<()> {
    let conn = setup_connection()?;

    // Test encoding
    let encoded: String =
        conn.query_row("SELECT base64_encode('hello world')", [], |row| row.get(0))?;
    assert_eq!(encoded, "aGVsbG8gd29ybGQ=");

    // Test decoding
    let decoded: Vec<u8> =
        conn.query_row("SELECT base64_decode('aGVsbG8gd29ybGQ=')", [], |row| {
            row.get(0)
        })?;
    assert_eq!(decoded, b"hello world");

    Ok(())
}

#[test]
fn test_user_authentication_workflow() -> Result<()> {
    let conn = setup_connection()?;

    // Create users table
    conn.execute(
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL
        )",
        [],
    )?;

    // Register a user with argon2
    let username = "alice";
    let password = "alice_password";

    conn.execute(
        "INSERT INTO users (username, password_hash) VALUES (?, argon2_hash(?))",
        [username, password],
    )?;

    // Verify authentication
    let authenticated: i64 = conn.query_row(
        "SELECT argon2_verify(?, password_hash) FROM users WHERE username = ?",
        [password, username],
        |row| row.get(0),
    )?;
    assert_eq!(authenticated, 1);

    // Verify wrong password fails
    let failed: i64 = conn.query_row(
        "SELECT argon2_verify(?, password_hash) FROM users WHERE username = ?",
        ["wrong_password", username],
        |row| row.get(0),
    )?;
    assert_eq!(failed, 0);

    Ok(())
}
