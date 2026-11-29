# Secure File Encryption Tool

A Python-based password-protected file encryption tool implementing AES-256-CBC encryption, HMAC-SHA256 authentication, and PBKDF2 key derivation.

The project focuses on understanding cryptographic primitives and building a secure encryption/decryption workflow.

## Features

- **AES-256-CBC:** Encrypts file contents using AES-256 in CBC mode.
- **PKCS#7 Padding:** Handles plaintext that is not a multiple of the AES block size.
- **SHA-256:** Custom implementation of the SHA-256 hashing algorithm.
- **HMAC-SHA256:** Message authentication to detect unauthorized modifications.
- **PBKDF2:** Derives encryption and authentication keys from a password.
- **Random Salt and IV:** Uses cryptographically secure random values.
- **Encrypt-then-MAC:** Authenticates the encrypted data before attempting decryption.
- **Command-Line Interface:** Supports file encryption and decryption with hidden password input.

## Cryptographic Design

The tool derives 64 bytes of key material from the user's password using PBKDF2-HMAC-SHA256 with 600,000 iterations.

The derived material is divided into:

- First 32 bytes: AES-256 encryption key.
- Remaining 32 bytes: HMAC authentication key.

Each encrypted file contains a header, ciphertext, and authentication tag.

The HMAC authenticates the header and ciphertext. During decryption, authentication is verified before the ciphertext is decrypted.

For implementation details, file format specifications, and design decisions, see [designDOC.md](designDOC.md).

## Project Structure

text
file-text-encryption-tool/
├── src/
│   ├── aes.py
│   ├── sha256.py
│   ├── hmac_sha256.py
│   ├── pbkdf2.py
│   ├── modes.py
│   ├── files_crypto.py
│   └── cli.py
├── tests/
│   └── test_file_crypto.py
├── designDOC.md
├── .gitignore
└── README.md


## Usage

**Requirements:** Python 3 and its standard library.

Clone the repository:


git clone https://github.com/ArpitKaushik7/file-text-encryption-tool.git
cd file-text-encryption-tool


### Encrypt a file


PYTHONPATH=src python3 src/cli.py encrypt input.txt encrypted.bin


### Decrypt a file


PYTHONPATH=src python3 src/cli.py decrypt encrypted.bin recovered.txt


The tool prompts for the password without displaying it in the terminal.

## Running Tests

Run the automated test suite:


PYTHONPATH=src python3 -m unittest discover -s tests -v


The tests cover:

- Encryption and decryption round-trip.
- Wrong password rejection.
- Ciphertext tampering.
- Header tampering.
- Truncated encrypted files.

## Security Notes

This project is intended for educational purposes and cryptographic implementation practice.

It uses custom implementations of cryptographic primitives, including AES, SHA-256, and HMAC-SHA256. Although tested against known reference vectors during development, these implementations have not undergone independent security auditing.

For production applications, use established, professionally audited cryptographic libraries and authenticated encryption schemes such as AES-GCM.

## Learning Objectives

- Understanding AES-256 and CBC mode.
- Implementing SHA-256 and HMAC.
- Understanding password-based key derivation.
- Applying Encrypt-then-MAC authentication.
- Designing a structured encrypted file format.
- Building a command-line encryption utility.