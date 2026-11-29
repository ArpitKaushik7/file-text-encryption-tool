from sha256 import sha256

def hmac_sha256(key: bytes, message: bytes) -> bytes:
    block_size = 64

    if len(key) > block_size:
        key = sha256(key)

    if len(key) < block_size:
        key += b'\x00' * (block_size - len(key))

    o_key_pad = bytes(b ^ 0x5c for b in key)
    i_key_pad = bytes(b ^ 0x36 for b in key)

    inner_hash = sha256(i_key_pad + message)

    return sha256(o_key_pad + inner_hash)

key = bytes.fromhex("0b" * 20)
message = b"Hi There"

print(hmac_sha256(key, message).hex())