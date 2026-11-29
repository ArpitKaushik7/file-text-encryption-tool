import hashlib

H_INITIAL = [
    0x6a09e667,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
    0x1f83d9ab,
    0x5be0cd19
]

K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

def right_rotate(value: int, shift: int) -> int:
    return ((value >> shift) | (value << (32 - shift))) & 0xFFFFFFFF

def choose(x: int, y: int, z: int) -> int:
    return (x & y) ^ (~x & z)

def majority(x: int, y: int, z: int) -> int:
    return (x & y) ^ (x & z) ^ (y & z)

def sigma0(x: int) -> int:
    return right_rotate(x, 7) ^ right_rotate(x, 18) ^ (x >> 3)

def sigma1(x: int) -> int:
    return right_rotate(x, 17) ^ right_rotate(x, 19) ^ (x >> 10)

def upper_sigma0(x: int) -> int:
    return right_rotate(x, 2) ^ right_rotate(x, 13) ^ right_rotate(x, 22)

def upper_sigma1(x: int) -> int:
    return right_rotate(x, 6) ^ right_rotate(x, 11) ^ right_rotate(x, 25)

def pad_message(message: bytes) -> bytes:
    original_length = len(message) * 8
    message += b'\x80'
    while (len(message) * 8 + 64) % 512 != 0:
        message += b'\x00'
    message += original_length.to_bytes(8, byteorder='big')
    return message

def parse_blocks(message: bytes) -> list:
    blocks = []
    for i in range(0, len(message), 64):
        block = message[i:i + 64]
        blocks.append([int.from_bytes(block[j:j + 4], byteorder='big') for j in range(0, 64, 4)])
    return blocks

def message_schedule(block: list) -> list:
    W = block + [0] * 48
    for t in range(16, 64):
        W[t] = (sigma1(W[t - 2]) + W[t - 7] + sigma0(W[t - 15]) + W[t - 16]) & 0xFFFFFFFF
    return W

def compress_block(block: list, H: list) -> list:
    W = message_schedule(block)
    a, b, c, d, e, f, g, h = H
    for t in range(64):
        T1 = (h + upper_sigma1(e) + choose(e, f, g) + K[t] + W[t]) & 0xFFFFFFFF
        T2 = (upper_sigma0(a) + majority(a, b, c)) & 0xFFFFFFFF
        h = g
        g = f
        f = e
        e = (d + T1) & 0xFFFFFFFF
        d = c
        c = b
        b = a
        a = (T1 + T2) & 0xFFFFFFFF
    return [(H[i] + val) & 0xFFFFFFFF for i, val in enumerate([a, b, c, d, e, f, g, h])]

def sha256(message: bytes) -> bytes:
    padded_message = pad_message(message)
    blocks = parse_blocks(padded_message)
    H = H_INITIAL.copy()
    for block in blocks:
        H = compress_block(block, H)
    return b"".join(h.to_bytes(4, byteorder="big") for h in H)

print(sha256(b"").hex())
# e3b0c44298fc1c149afbf4c8996fb924
# 27ae41e4649b934ca495991b7852b855

print(sha256(b"abc").hex())
# ba7816bf8f01cfea414140de5dae2223
# b00361a396177a9cb410ff61f20015ad

test_message = b"a" * 1000

print(sha256(test_message).hex())
print(hashlib.sha256(test_message).hexdigest())