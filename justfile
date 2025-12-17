# justfile - Task automation for sqlite-crypto-ext

# Default recipe to display help
default:
    @just --list

# Build the extension
build:
    cargo build --release

# Build for specific targets
build-linux:
    cargo build --release --target x86_64-unknown-linux-gnu

build-macos:
    cargo build --release --target x86_64-apple-darwin

build-macos-arm:
    cargo build --release --target aarch64-apple-darwin

build-windows:
    cargo build --release --target x86_64-pc-windows-gnu

# Run tests
test:
    cargo test

# Run tests with output
test-verbose:
    cargo test -- --nocapture

# Run integration tests
test-integration:
    cargo test --test integration_test

# Run benchmarks
bench:
    cargo bench

# Check code formatting
fmt-check:
    cargo fmt -- --check

# Format code
fmt:
    cargo fmt

# Run clippy lints
lint:
    cargo clippy -- -D warnings

# Run all checks (fmt, lint, test)
check: fmt-check lint test

# Clean build artifacts
clean:
    cargo clean

# Install extension to local SQLite
install:
    #!/usr/bin/env bash
    set -euo pipefail
    
    # Detect OS and set extension path
    if [[ "$OSTYPE" == "darwin"* ]]; then
        ext_path="target/release/libsqlite_crypto_ext.dylib"
        install_dir="/usr/local/lib/sqlite3"
    elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
        ext_path="target/release/libsqlite_crypto_ext.so"
        install_dir="/usr/local/lib/sqlite3"
    else
        echo "Unsupported OS: $OSTYPE"
        exit 1
    fi
    
    if [ -f "$ext_path" ]; then
        echo "Installing extension..."
        sudo mkdir -p "$install_dir"
        sudo cp "$ext_path" "$install_dir/"
        echo "Extension installed to $install_dir!"
    else
        echo "Extension not built. Run 'just build' first."
        exit 1
    fi

# Run example
example name:
    cargo run --example {{name}}

# Create release build and generate docs
release: clean build test
    cargo doc --no-deps

# Development watch mode (requires cargo-watch)
watch:
    cargo watch -x test

# Run security audit (requires cargo-audit)
audit:
    cargo audit

# Build documentation and open in browser
docs:
    cargo doc --no-deps --open

# Check for outdated dependencies
outdated:
    cargo outdated
