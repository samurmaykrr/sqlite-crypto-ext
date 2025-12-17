//! Example demonstrating how to load the SQLite crypto extension dynamically.
//!
//! Build the extension first:
//!   cargo build --release
//!
//! Then run this example:
//!   cargo run --example load_extension --features=rusqlite_tests

use rusqlite::{Connection, Result};

fn main() -> Result<()> {
    println!("=== Loading SQLite Crypto Extension ===\n");
    
    let db = Connection::open_in_memory()?;
    println!("✓ Database opened");
    
    // Determine the extension file based on the platform
    #[cfg(target_os = "macos")]
    let ext_path = "./target/release/libsqlite_crypto_ext.dylib";
    
    #[cfg(target_os = "linux")]
    let ext_path = "./target/release/libsqlite_crypto_ext.so";
    
    #[cfg(target_os = "windows")]
    let ext_path = "./target/release/sqlite_crypto_ext.dll";
    
    // Load the extension
    unsafe {
        db.load_extension_enable()?;
        db.load_extension(ext_path, None)?;
        db.load_extension_disable()?;
    }
    println!("✓ Extension loaded from {}\n", ext_path);
    
    // Test various cryptographic functions
    println!("Testing cryptographic functions:\n");
    
    // SHA-256
    let hash: String = db.query_row("SELECT sha256('hello world')", [], |row| row.get(0))?;
    println!("SHA-256('hello world'):");
    println!("  {}\n", hash);
    
    // SHA3-256
    let hash: String = db.query_row("SELECT sha3_256('hello world')", [], |row| row.get(0))?;
    println!("SHA3-256('hello world'):");
    println!("  {}\n", hash);
    
    // BLAKE3
    let hash: String = db.query_row("SELECT blake3('hello world')", [], |row| row.get(0))?;
    println!("BLAKE3('hello world'):");
    println!("  {}\n", hash);
    
    // Bcrypt password hashing
    let bcrypt_hash: String = db.query_row("SELECT bcrypt_hash('password123', 10)", [], |row| row.get(0))?;
    println!("Bcrypt hash of 'password123':");
    println!("  {}\n", bcrypt_hash);
    
    let valid: bool = db.query_row(
        "SELECT bcrypt_verify('password123', ?)",
        [&bcrypt_hash],
        |row| row.get(0),
    )?;
    println!("Verify 'password123': {}\n", valid);
    
    // Encoding utilities
    let hex: String = db.query_row("SELECT hex_encode('test')", [], |row| row.get(0))?;
    println!("Hex encode 'test': {}", hex);
    
    let base64: String = db.query_row("SELECT base64_encode('test')", [], |row| row.get(0))?;
    println!("Base64 encode 'test': {}\n", base64);
    
    println!("=== All tests passed! ===");
    
    Ok(())
}
