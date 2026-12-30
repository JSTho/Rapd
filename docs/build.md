# Building Rapidly Tech Core from Source

This guide provides detailed instructions for building Rapidly Tech Core on various platforms.

## Platform Support

- **Linux**: x86_64, ARM64, ARMv7/v8
- **macOS**: Intel x86_64, Apple Silicon (M1/M2/M3/M4)
- **Windows**: x86_64, x86 (via MSYS2)

## Dependencies

| Dependency | Min. Version | Ubuntu/Debian | macOS (Homebrew) | Purpose |
|------------|--------------|---------------|------------------|---------|  
| GCC/Clang | GCC 7 (C++17) | `build-essential` | Xcode CLI tools | C++ compiler |
| CMake | 3.10 | `cmake` | `cmake` | Build system |
| Boost | 1.69 | `libboost-all-dev` | `boost` | C++ libraries |
| OpenSSL | 1.1.1 | `libssl-dev` | `openssl` | Cryptography |
| libsodium | 1.0+ | `libsodium-dev` | `libsodium` | Ed25519 signatures |
| libzmq | 4.2.0 | `libzmq3-dev` | `zeromq` | ZeroMQ messaging |
| libunbound | 1.4.16 | `libunbound-dev` | `unbound` | DNS resolution |
| gRPC and protobuf (optional) | protobuf 3.15 (tested: gRPC 1.51, protobuf 3.21) | `libgrpc++-dev protobuf-compiler-grpc libprotobuf-dev` | `grpc` | the wallet's swaps through Haveno ([SAVINGS.md](SAVINGS.md)); without them the wallet builds without swaps |

## Build Instructions

### Linux (Ubuntu/Debian)

```bash
# Install dependencies
sudo apt update && sudo apt install -y \
  build-essential cmake pkg-config \
  libboost-all-dev libssl-dev libzmq3-dev \
  libsodium-dev libunbound-dev

# Clone and build
git clone https://github.com/JSTho/Rapd.git
cd Rapd
make release -j$(nproc)

# Binaries in: build/release/bin/rapidlyd
```

#### Static Build (Linux)

For portable binaries that don't depend on system libraries:

```bash
make release-static -j$(nproc)
```

### macOS (Intel & Apple Silicon M1/M2/M3/M4)

#### Install Xcode Command Line Tools

```bash
xcode-select --install
```

#### Install Homebrew (if not installed)

```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

#### Install Dependencies and Build

```bash
# Install dependencies
brew install cmake boost openssl@3 zeromq libsodium unbound

# Clone and build
git clone https://github.com/JSTho/Rapd.git
cd Rapd
make release -j$(sysctl -n hw.ncpu)

# Binaries in: build/release/bin/rapidlyd
```

> **Note for M1/M2/M3/M4**: Native ARM64 build is automatically detected and optimized for Apple Silicon.

#### Troubleshooting on macOS

If you encounter OpenSSL linking issues:

```bash
export OPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3
make release -j$(sysctl -n hw.ncpu)
```

### Windows (MSYS2)

#### Install MSYS2

1. Download and install MSYS2 from [https://www.msys2.org/](https://www.msys2.org/)
2. Open MSYS2 MinGW 64-bit terminal

#### Install Dependencies

```bash
# Update package database
pacman -Syu

# Install build tools and dependencies
pacman -S mingw-w64-x86_64-toolchain make mingw-w64-x86_64-cmake \
  mingw-w64-x86_64-boost mingw-w64-x86_64-openssl \
  mingw-w64-x86_64-zeromq mingw-w64-x86_64-libsodium \
  mingw-w64-x86_64-unbound
```

#### Build

```bash
# Clone repository
git clone https://github.com/JSTho/Rapd.git
cd Rapd

# Build for 64-bit Windows
make release-static-win64

# Binaries in: build/release/bin/
```

For 32-bit Windows:

```bash
make release-static-win32
```

## Advanced Build Options

### Building with Tests

```bash
make release-test
```

> **Note**: `core_tests` may take several hours to complete.

### Debug Build

For development and debugging purposes:

```bash
make debug
```

### Portable Builds

Build binaries that work across different systems:

```bash
# Linux x86_64
make release-static-linux-x86_64

# Linux ARM64
make release-static-linux-armv8

# Linux ARMv7
make release-static-linux-armv7

# Windows 64-bit
make release-static-win64

# Windows 32-bit
make release-static-win32
```

### Custom CMake Configuration

For advanced users who need custom build settings:

```bash
mkdir -p build/release
cd build/release

cmake -D STATIC=ON \
      -D ARCH="x86-64" \
      -D BUILD_64=ON \
      -D CMAKE_BUILD_TYPE=release \
      ../..

make -j$(nproc)
```

#### Common CMake Options

| Option | Values | Description |
|--------|--------|-------------|
| `STATIC` | ON/OFF | Build static binaries |
| `BUILD_64` | ON/OFF | Build 64-bit binaries |
| `BUILD_TESTS` | ON/OFF | Build test suite |
| `ARCH` | "x86-64", "armv8-a", etc. | Target architecture |
| `CMAKE_BUILD_TYPE` | release/debug | Build type |

## Running the Daemon

After building, the `rapidlyd` daemon binary will be in `build/release/bin/`.

### Basic Usage

```bash
# Run in foreground
./build/release/bin/rapidlyd

# Run in background
./build/release/bin/rapidlyd --detach --log-file rapidlyd.log

# Show all options
./build/release/bin/rapidlyd --help
```

### Using Configuration File

Create a configuration file (e.g., `rapidlyd.conf`):

```
data-dir=/var/lib/rapidly
log-file=/var/log/rapidly/rapidlyd.log
log-level=1
max-concurrency=4
```

Run with configuration:

```bash
./build/release/bin/rapidlyd --config-file rapidlyd.conf
```

### SystemD Service (Linux)

1. Copy the program and the service file:
```bash
sudo cp build/release/bin/rapidlyd /usr/local/bin/
sudo cp utils/systemd/rapidlyd.service /etc/systemd/system/
```

2. Copy configuration (the service file reads `/etc/rapidly/rapidlyd.conf`):
```bash
sudo mkdir -p /etc/rapidly
sudo cp utils/conf/rapidlyd.conf /etc/rapidly/
```

3. Create rapidly user:
```bash
sudo useradd -r -s /bin/false rapidly
sudo mkdir -p /var/lib/rapidly
sudo chown rapidly:rapidly /var/lib/rapidly
```

4. Enable and start service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable rapidlyd
sudo systemctl start rapidlyd
sudo systemctl status rapidlyd
```

## Verification

After building, verify the binaries:

```bash
# Check version
./build/release/bin/rapidlyd --version

# Run basic tests
make release-test
```

## Troubleshooting

### Common Issues

**Issue**: Build fails with "Boost not found"

**Solution**: Ensure Boost 1.69 or newer is installed (Ubuntu 18.04 has 1.65, which is too old):
```bash
# Ubuntu/Debian
sudo apt install libboost-all-dev

# macOS
brew install boost
```

---

**Issue**: OpenSSL linking errors on macOS

**Solution**: Specify OpenSSL path:
```bash
export OPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3
```

---

**Issue**: Insufficient memory during compilation

**Solution**: Reduce parallel jobs:
```bash
make release -j2  # Use only 2 parallel jobs
```

## Performance Tips

- Use `-j$(nproc)` for parallel compilation (Linux)
- Use `-j$(sysctl -n hw.ncpu)` for parallel compilation (macOS)
- Allocate at least 2GB RAM per compilation thread
- SSD storage significantly speeds up compilation

## Getting Help

If you encounter build issues:

1. Check [GitHub Issues](https://github.com/Xcash-Tech/xcash-tech-core/issues)
2. Join [Discord](https://discord.gg/4CAahnd) for community support
3. Review CMake output for specific error messages
4. Ensure all dependencies are correctly installed

---

**Last Updated**: December 2025  
**Rapidly Tech Core Version**: Migration Network Branch
