from aes import encrypt_block,decrypt_block

def pad(data: bytes) -> bytes:
    padding_length = 16 - (len(data) % 16)
    padding = bytes([padding_length] * padding_length)
    return data + padding

def unpad(data: bytes) -> bytes:
    if not data or len(data) % 16 != 0:
        raise ValueError("Invalid padded data.")
    padding_length = data[-1]
    if padding_length < 1 or padding_length > 16:
        raise ValueError("Invalid padding length.")
    if data[-padding_length:] != bytes([padding_length] * padding_length):
        raise ValueError("Invalid padding.")
    return data[:-padding_length]

def encrypt_cbc(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key.")
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes long.")
    padded_plaintext = pad(plaintext)
    ciphertext = b""
    previous_block = iv
    for i in range(0, len(padded_plaintext), 16):
        block = padded_plaintext[i:i + 16]
        block_to_encrypt = bytes(a ^ b for a, b in zip(block, previous_block))
        encrypted_block = encrypt_block(block_to_encrypt, key)
        ciphertext += encrypted_block
        previous_block = encrypted_block
    return ciphertext

def decrypt_cbc(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key.")
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes long.")
    if not ciphertext or len(ciphertext) % 16 != 0:
        raise ValueError("Invalid ciphertext length.")
    plaintext = b""
    previous_block = iv
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i + 16]
        decrypted_block = decrypt_block(block, key)
        plaintext_block = bytes(a ^ b for a, b in zip(decrypted_block, previous_block))
        plaintext += plaintext_block
        previous_block = block
    return unpad(plaintext)