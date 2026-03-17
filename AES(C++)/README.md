https://drive.google.com/file/d/1wiZuYdm4YTneDBilmh7FOJ-VkvidPzRk/view?usp=sharing


# AES-QT — AES Encrypt & Decrypt (Qt)

A desktop application for **AES encryption and decryption** built with **Qt 6** and **OpenSSL**. It supports AES-128-CBC and AES-256-CBC with password-based key derivation (PBKDF2-HMAC-SHA256).

## Features

- **Encrypt** plain text with a password; output is base64-encoded (salt + IV + ciphertext).
- **Decrypt** base64-encoded data with the same password.
- **Modes:** AES-256-CBC (default) and AES-128-CBC.
- **Key derivation:** PBKDF2-HMAC-SHA256 with 10,000 iterations and random salt.

## Requirements

- **Qt 6** (Widgets)
- **CMake** 3.16+
- **OpenSSL** (libcrypto) — development headers and library
- C++17 compiler

### Windows

- Install [Qt 6](https://www.qt.io/download) (e.g. MinGW or MSVC).
- Install OpenSSL, e.g.:
  - [vcpkg](https://vcpkg.io): `vcpkg install openssl:x64-windows`
  - Or [OpenSSL binaries](https://slproweb.com/products/Win32OpenSSL.html) and set `OPENSSL_ROOT_DIR` in CMake.

### Linux

```bash
# Ubuntu/Debian
sudo apt install qt6-base-dev libssl-dev cmake build-essential

# Fedora
sudo dnf install qt6-qtbase-devel openssl-devel cmake gcc-c++
```

### macOS

```bash
brew install qt@6 openssl cmake
```

## Build

From the project root:

```bash
mkdir build
cd build
cmake .. -DCMAKE_PREFIX_PATH=/path/to/Qt/6.x/gcc_64   # or your Qt path
cmake --build . --config Release
```

### Windows (example with Qt and vcpkg OpenSSL)

```powershell
mkdir build
cd build
cmake .. -DCMAKE_PREFIX_PATH="C:\Qt\6.5.0\msvc2019_64" -DCMAKE_TOOLCHAIN_FILE="C:\vcpkg\scripts\buildsystems\vcpkg.cmake"
cmake --build . --config Release
```

Run the executable from `build/Release/AES-QT.exe` (or `build/AES-QT` on Linux/macOS). Ensure Qt and OpenSSL DLLs are in the path or next to the executable (on Windows you may need to copy Qt DLLs or use `windeployqt`).

## Usage

1. Enter a **password** (same for encrypt and decrypt).
2. Choose **AES-256-CBC** or **AES-128-CBC**.
3. **Encrypt:** type plain text in the input box, click **Encrypt**. Copy the base64 result from the output.
4. **Decrypt:** paste the base64 ciphertext in the input box, click **Decrypt**. The plain text appears in the output.

## License

Use and modify as you like. OpenSSL and Qt have their own licenses.
