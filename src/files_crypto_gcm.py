import hashlib
import secrets
from aes_gcm import encrypt, decrypt

def derive_key(password: bytes, salt: bytes) -> bytes:
    key = hashlib.pbkdf2_hmac(
        "sha256",
        password,
        salt,
        600_000,
        dklen=32
    )

    return key

def generate_parameters() -> tuple[bytes, bytes]:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)

    return salt, nonce

def encrypt_file(input_path: str, output_path: str, password: bytes) -> None:
    salt, nonce = generate_parameters()
    key = derive_key(password, salt)
    with open(input_path, "rb") as f:
        plaintext = f.read()
    magic = b"FTGCM001"
    header = magic + salt + nonce
    ciphertext = encrypt(key, nonce, plaintext, header)
    encrypted_data = header + ciphertext
    with open(output_path, "wb") as f:
        f.write(encrypted_data)

def decrypt_file(input_path: str, output_path: str, password: bytes) -> None:
    with open(input_path, "rb") as f:
        encrypted_data = f.read()
    if encrypted_data[:8] != b"FTGCM001":
        raise ValueError("Invalid encrypted file format")
    if len(encrypted_data) < 52:
        raise ValueError("Invalid or truncated encrypted file")

    salt = encrypted_data[8:24]
    nonce = encrypted_data[24:36]
    ciphertext = encrypted_data[36:]
    header = encrypted_data[:36]

    key = derive_key(password, salt)
    plaintext = decrypt(key, nonce, ciphertext, header)
    with open(output_path, "wb") as f:
        f.write(plaintext)