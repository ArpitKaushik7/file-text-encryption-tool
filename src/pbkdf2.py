from hmac_sha256 import hmac_sha256
import hashlib


def pbkdf2_hmac_sha256(
    password: bytes,
    salt: bytes,
    iterations: int,
    dklen: int
) -> bytes:
    """
    Implements PBKDF2 with HMAC-SHA256 as the pseudorandom function.

    :param password: The input password (as bytes).
    :param salt: The salt value (as bytes).
    :param iterations: The number of iterations to perform.
    :param dklen: The desired length of the derived key in bytes.
    :return: The derived key (as bytes).
    """

    hlen = 32  # SHA-256 produces a 32-byte hash

    if iterations < 1:
        raise ValueError("Iterations must be at least 1.")

    if dklen < 1 or dklen > (2**32 - 1) * hlen:
        raise ValueError("Invalid derived key length.")

    l = -(-dklen // hlen)  # Ceiling division to determine the number of blocks
    r = dklen - (l - 1) * hlen  # Length of the last block

    derived_key = b""
    for i in range(1, l + 1):
        # Construct the block index as a 4-byte big-endian integer
        block_index = i.to_bytes(4, byteorder='big')
        # Initial U value
        u = hmac_sha256(password, salt + block_index)
        t = u
        for _ in range(1, iterations):
            u = hmac_sha256(password, u)
            t = bytes(x ^ y for x, y in zip(t, u))
        derived_key += t

    return derived_key[:dklen]

password = b"password"
salt = b"salt"

result = pbkdf2_hmac_sha256(password, salt, 1, 32)

print(result.hex())

actual = pbkdf2_hmac_sha256(b"password", b"salt", 1000, 64)
expected = hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 1000, dklen=64)

print(actual == expected)