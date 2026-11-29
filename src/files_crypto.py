import secrets
import hmac
import hashlib
from pathlib import Path
from modes import encrypt_cbc, decrypt_cbc
from hmac_sha256 import hmac_sha256

MAGIC = b"FTEXTENC"
VERSION = 1
KDF_ID = 1
ITERATIONS = 600_000

SALT_SIZE = 16
IV_SIZE = 16
TAG_SIZE = 32
HEADER_SIZE = 54

def encrypt_bytes(plaintext: bytes, password: bytes) -> bytes:
    salt = secrets.token_bytes(SALT_SIZE)
    iv = secrets.token_bytes(IV_SIZE)

    derived_key = hashlib.pbkdf2_hmac(
        "sha256", password, salt, ITERATIONS, dklen=64
    )

    aes_key = derived_key[:32]
    mac_key = derived_key[32:]

    ciphertext = encrypt_cbc(plaintext, aes_key, iv)

    header = (
        MAGIC
        + VERSION.to_bytes(1, "big")
        + KDF_ID.to_bytes(1, "big")
        + ITERATIONS.to_bytes(4, "big")
        + salt
        + iv
        + len(ciphertext).to_bytes(8, "big")
    )

    tag = hmac_sha256(mac_key, header + ciphertext)

    return header + ciphertext + tag


def decrypt_bytes(encrypted_data: bytes, password: bytes) -> bytes:
    if len(encrypted_data) < HEADER_SIZE + TAG_SIZE:
        raise ValueError("Invalid encrypted file.")

    # Extract header
    header = encrypted_data[:HEADER_SIZE]

    # Validate magic
    if header[:8] != MAGIC:
        raise ValueError("Invalid file format.")

    # Extract version and KDF ID
    version = header[8]
    kdf_id = header[9]

    if version != VERSION:
        raise ValueError("Unsupported file version.")

    if kdf_id != KDF_ID:
        raise ValueError("Unsupported KDF.")

    # Extract iteration count, salt, IV and ciphertext length
    iterations = int.from_bytes(header[10:14], "big")
    salt = header[14:30]
    iv = header[30:46]
    ciphertext_length = int.from_bytes(header[46:54], "big")

    if not 1 <= iterations <= 1_000_000:
        raise ValueError("Invalid iteration count.")

    if ciphertext_length == 0 or ciphertext_length % 16 != 0:
        raise ValueError("Invalid ciphertext length.")

    expected_length = HEADER_SIZE + ciphertext_length + TAG_SIZE

    if len(encrypted_data) != expected_length:
        raise ValueError("Invalid encrypted file length.")

    ciphertext = encrypted_data[HEADER_SIZE:HEADER_SIZE + ciphertext_length]
    received_tag = encrypted_data[-TAG_SIZE:]

    # Derive keys
    derived_key = hashlib.pbkdf2_hmac(
        "sha256", password, salt, iterations, dklen=64
    )

    aes_key = derived_key[:32]
    mac_key = derived_key[32:]

    # Verify authentication BEFORE decryption
    expected_tag = hmac_sha256(mac_key, header + ciphertext)

    if not hmac.compare_digest(received_tag, expected_tag):
        raise ValueError("Authentication failed. Wrong password or modified file.")

    # Decrypt only after successful authentication
    plaintext = decrypt_cbc(ciphertext, aes_key, iv)

    return plaintext

def encrypt_file(input_path, output_path, password):
    input_path = Path(input_path)
    output_path = Path(output_path)

    if input_path.resolve() == output_path.resolve():
        raise ValueError("Input and output files must be different.")

    plaintext = input_path.read_bytes()
    encrypted_data = encrypt_bytes(plaintext, password)
    output_path.write_bytes(encrypted_data)


def decrypt_file(input_path, output_path, password):
    input_path = Path(input_path)
    output_path = Path(output_path)

    if input_path.resolve() == output_path.resolve():
        raise ValueError("Input and output files must be different.")

    encrypted_data = input_path.read_bytes()
    plaintext = decrypt_bytes(encrypted_data, password)
    output_path.write_bytes(plaintext)

if __name__ == "__main__":
    password = b"mypassword"

    encrypt_file("../sample.txt", "../sample.enc", password)
    decrypt_file("../sample.enc", "../recovered.txt", password)

    original = Path("../sample.txt").read_bytes()
    recovered = Path("../recovered.txt").read_bytes()

    print("File encryption test:", original == recovered)