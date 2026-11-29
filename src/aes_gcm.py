from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    associated_data: bytes | None = None
) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.encrypt(nonce, plaintext, associated_data)


def decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    associated_data: bytes | None = None
) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data)

if __name__ == "__main__":
    import secrets

    key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    plaintext = b"Hello AES-GCM"

    ciphertext = encrypt(key, nonce, plaintext)
    decrypted = decrypt(key, nonce, ciphertext)

    tampered = bytearray(ciphertext)
    tampered[0] ^= 1

    try:
        decrypt(key, nonce, bytes(tampered))
    except Exception as e:
        print("Tampering detected:", type(e).__name__)

    print("Original:", plaintext)
    print("Ciphertext:", ciphertext.hex())
    print("Decrypted:", decrypted)
    print("Match:", plaintext == decrypted)