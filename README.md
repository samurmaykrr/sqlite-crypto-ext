# sqlite-crypto-ext

A Rust-based SQLite extension that provides cryptographic hashing functions (bcrypt, SHA-2, SHA-3, BLAKE2, BLAKE3, Argon2) and encoding utilities as SQL functions.

## Features

### Password Hashing
- **Argon2** (recommended for passwords)
  - `argon2_hash(password)` - Hash password with Argon2id
  - `argon2_verify(password, hash)` - Verify password against hash

- **bcrypt**
  - `bcrypt_hash(password, cost)` - Hash password with bcrypt
  - `bcrypt_verify(password, hash)` - Verify password against hash

### Cryptographic Hash Functions
- **SHA-2 Family**
  - `sha256(data)` - SHA-256 hash
  - `sha384(data)` - SHA-384 hash
  - `sha512(data)` - SHA-512 hash

- **SHA-3 Family**
  - `sha3_256(data)` - SHA3-256 hash
  - `sha3_384(data)` - SHA3-384 hash
  - `sha3_512(data)` - SHA3-512 hash

- **BLAKE2**
  - `blake2b(data)` - BLAKE2b-512 hash
  - `blake2s(data)` - BLAKE2s-256 hash

- **BLAKE3**
  - `blake3(data)` - BLAKE3 hash (modern, fast)

### Encoding Utilities
- `hex_encode(data)` - Convert bytes to hex string
- `hex_decode(hex_string)` - Convert hex string to bytes
- `base64_encode(data)` - Base64 encoding
- `base64_decode(encoded)` - Base64 decoding

## Installation

### Prerequisites
- Rust (1.70+)
- SQLite3
- [just](https://github.com/casey/just) command runner (optional, for build automation)

### Building

```bash
# Build the extension
cargo build --release

# Or using just
just build
```

The compiled extension will be at:
- macOS: `target/release/libsqlite_crypto_ext.dylib`
- Linux: `target/release/libsqlite_crypto_ext.so`
- Windows: `target/release/sqlite_crypto_ext.dll`

### Installing System-Wide

```bash
# Using just (recommended)
just install

# Or manually copy the extension to your SQLite extensions directory
# macOS/Linux:
sudo mkdir -p /usr/local/lib/sqlite3
sudo cp target/release/libsqlite_crypto_ext.{so,dylib} /usr/local/lib/sqlite3/
```

## Usage

### Using in Rust

Add to your `Cargo.toml`:

```toml
[dependencies]
sqlite-crypto-ext = { path = "path/to/sqlite-crypto-ext" }
rusqlite = "0.31"
```

Example:

```rust
use rusqlite::Connection;
use sqlite_crypto_ext::register_functions;

fn main() -> rusqlite::Result<()> {
    let conn = Connection::open_in_memory()?;
    register_functions(&conn)?;

    // Use cryptographic functions
    let hash: String = conn.query_row(
        "SELECT sha256('hello world')",
        [],
        |row| row.get(0),
    )?;
    println!("SHA-256: {}", hash);

    Ok(())
}
```

### Using in SQLite CLI

```sql
-- Load the extension
.load ./target/release/libsqlite_crypto_ext

-- Create a users table
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Insert user with Argon2 password (recommended)
INSERT INTO users (username, password_hash)
VALUES ('alice', argon2_hash('alice_password'));

-- Or use bcrypt
INSERT INTO users (username, password_hash)
VALUES ('bob', bcrypt_hash('bob_password', 12));

-- Authenticate user
SELECT argon2_verify('alice_password', password_hash) as authenticated
FROM users
WHERE username = 'alice';
-- Returns: 1 (success) or 0 (failed)

-- Hash data with SHA-256
SELECT sha256('important data') as checksum;

-- BLAKE3 for fast hashing
SELECT blake3('large data blob') as hash;

-- Hex encoding/decoding
SELECT hex_encode('hello') as encoded;
SELECT hex_decode('68656c6c6f') as decoded;

-- Base64 encoding/decoding
SELECT base64_encode('hello world') as encoded;
SELECT base64_decode('aGVsbG8gd29ybGQ=') as decoded;
```

## Examples

Run the included examples:

```bash
# Basic usage example
cargo run --example basic_usage

# Password authentication example
cargo run --example password_auth

# Or using just
just example basic_usage
just example password_auth
```

## Development

### Running Tests

```bash
# Run all tests
cargo test

# Or using just
just test

# Run with output
just test-verbose

# Run integration tests only
just test-integration
```

### Code Quality

```bash
# Format code
just fmt

# Run linter
just lint

# Run all checks (format, lint, test)
just check
```

### Building for Different Platforms

```bash
# macOS (Intel)
just build-macos

# macOS (Apple Silicon)
just build-macos-arm

# Linux
just build-linux

# Windows
just build-windows
```

## Security Considerations

### Password Hashing
- **Use Argon2** for new applications (recommended by OWASP)
- bcrypt is also secure but slower to compute than Argon2
- Always use appropriate cost factors:
  - bcrypt: minimum cost of 12 (higher is more secure but slower)
  - Argon2: uses secure defaults

### Hash Functions
- **SHA-2/SHA-3**: Suitable for checksums and data integrity
- **BLAKE2/BLAKE3**: Faster alternative to SHA-2, suitable for checksums
- **DO NOT** use plain hash functions (SHA, BLAKE) for passwords

### Constant-Time Comparison
- Password verification functions use constant-time comparison to prevent timing attacks

## Performance

Approximate performance on modern hardware (2023):

| Function | Speed | Use Case |
|----------|-------|----------|
| BLAKE3 | ~3 GB/s | Fast checksums |
| BLAKE2b | ~1 GB/s | Fast checksums |
| SHA-256 | ~500 MB/s | Standard checksums |
| SHA-512 | ~800 MB/s | Standard checksums |
| SHA3-256 | ~200 MB/s | Cryptographic hashing |
| bcrypt (cost=12) | ~10 ms/hash | Password hashing |
| Argon2 | ~50 ms/hash | Password hashing (recommended) |

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## Architecture

This extension is built using the [sqlite-loadable](https://github.com/asg017/sqlite-loadable-rs) framework, which provides a safe and efficient way to create SQLite extensions in Rust.

## Credits

This project uses the following excellent Rust crates:
- [sqlite-loadable](https://github.com/asg017/sqlite-loadable-rs) - Framework for building SQLite extensions
- [rusqlite](https://github.com/rusqlite/rusqlite) - SQLite bindings (for tests)
- [bcrypt](https://github.com/Keats/rust-bcrypt) - bcrypt password hashing
- [RustCrypto](https://github.com/RustCrypto) - SHA-2, SHA-3, BLAKE2 implementations
- [blake3](https://github.com/BLAKE3-team/BLAKE3) - BLAKE3 hashing
- [argon2](https://github.com/RustCrypto/password-hashes) - Argon2 password hashing
