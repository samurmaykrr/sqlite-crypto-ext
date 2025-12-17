#!/bin/bash
# Demo script showing how to use the SQLite crypto extension

set -e

# Build the extension
echo "Building extension..."
cargo build --release

echo ""
echo "=================================="
echo "SQLite Crypto Extension Demo"
echo "=================================="
echo ""

# Run the demo
sqlite3 :memory: <<'EOF'
.load ./target/release/libsqlite_crypto_ext.dylib
.mode column
.headers on

-- SHA-2 Functions
SELECT '=== SHA-2 Hashing ===' AS demo;
SELECT sha256('hello world') AS sha256_hash;
SELECT sha512('sensitive data') AS sha512_hash;

-- SHA-3 Functions
SELECT '';
SELECT '=== SHA-3 Hashing ===' AS demo;
SELECT sha3_256('data') AS sha3_256_hash;
SELECT sha3_512('more data') AS sha3_512_hash;

-- BLAKE Functions
SELECT '';
SELECT '=== BLAKE Hashing ===' AS demo;
SELECT blake3('fast hash') AS blake3_hash;
SELECT blake2b('blake2 hash') AS blake2b_hash;

-- Password Hashing with Bcrypt
SELECT '';
SELECT '=== Bcrypt Password Hashing ===' AS demo;
CREATE TEMP TABLE users (username TEXT, password_hash TEXT);
INSERT INTO users VALUES ('alice', bcrypt_hash('alice_password'));
INSERT INTO users VALUES ('bob', bcrypt_hash('bob_secret123'));

SELECT username, password_hash FROM users;

-- Verify passwords
SELECT '';
SELECT 'Password Verification:' AS demo;
SELECT 
    'alice' AS user,
    bcrypt_verify('alice_password', (SELECT password_hash FROM users WHERE username='alice')) AS password_correct,
    bcrypt_verify('wrong_password', (SELECT password_hash FROM users WHERE username='alice')) AS wrong_password;

-- Argon2 Password Hashing
SELECT '';
SELECT '=== Argon2 Password Hashing ===' AS demo;
CREATE TEMP TABLE secure_users (username TEXT, password_hash TEXT);
INSERT INTO secure_users VALUES ('charlie', argon2_hash('charlie_pass'));
INSERT INTO secure_users VALUES ('diana', argon2_hash('diana_secret'));

SELECT username, password_hash FROM secure_users;

-- Verify Argon2 passwords
SELECT '';
SELECT 'Argon2 Verification:' AS demo;
SELECT 
    'charlie' AS user,
    argon2_verify('charlie_pass', (SELECT password_hash FROM secure_users WHERE username='charlie')) AS password_correct,
    argon2_verify('wrong_pass', (SELECT password_hash FROM secure_users WHERE username='charlie')) AS wrong_password;

-- Encoding Functions
SELECT '';
SELECT '=== Encoding Functions ===' AS demo;
SELECT 
    'Hello, World!' AS original,
    hex_encode('Hello, World!') AS hex_encoded,
    base64_encode('Hello, World!') AS base64_encoded;

SELECT '';
SELECT 'Decoding:' AS demo;
SELECT hex_decode(hex_encode('secret data')) AS hex_decoded;
SELECT base64_decode(base64_encode('another secret')) AS base64_decoded;

-- Practical Example: Secure User Table
SELECT '';
SELECT '=== Practical Example: User Authentication ===' AS demo;
CREATE TEMP TABLE app_users (
    id INTEGER PRIMARY KEY,
    email TEXT UNIQUE,
    password_hash TEXT,
    created_at TEXT
);

-- Register users
INSERT INTO app_users (email, password_hash, created_at) 
VALUES ('user@example.com', argon2_hash('MySecurePassword123!'), datetime('now'));

INSERT INTO app_users (email, password_hash, created_at) 
VALUES ('admin@example.com', argon2_hash('AdminPass456!'), datetime('now'));

-- Show users (without showing actual passwords)
SELECT id, email, substr(password_hash, 1, 30) || '...' AS hash_preview, created_at 
FROM app_users;

-- Authenticate user
SELECT '';
SELECT 'Login Attempt:' AS demo;
SELECT 
    email,
    argon2_verify('MySecurePassword123!', password_hash) AS login_success
FROM app_users 
WHERE email = 'user@example.com';

SELECT 
    email,
    argon2_verify('WrongPassword', password_hash) AS login_fails
FROM app_users 
WHERE email = 'user@example.com';
EOF

echo ""
echo "=================================="
echo "Demo Complete!"
echo "=================================="
