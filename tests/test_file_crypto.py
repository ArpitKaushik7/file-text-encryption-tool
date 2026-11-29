import unittest

from files_crypto import encrypt_bytes, decrypt_bytes

class TestFileCrypto(unittest.TestCase):

    def setUp(self):
        self.password = b"mypassword"
        self.plaintext = b"Testing secure file encryption!"

        self.encrypted = encrypt_bytes(
            self.plaintext,
            self.password
        )

    def test_encryption_decryption(self):
        decrypted = decrypt_bytes(self.encrypted, self.password)
        self.assertEqual(decrypted, self.plaintext)

    def test_wrong_password(self):
        with self.assertRaises(ValueError):
            decrypt_bytes(self.encrypted, b"wrongpassword")

    def test_ciphertext_tampering(self):
        tampered = bytearray(self.encrypted)
        tampered[60] ^= 1

        with self.assertRaises(ValueError):
            decrypt_bytes(bytes(tampered), self.password)

    def test_header_tampering(self):
        tampered = bytearray(self.encrypted)
        tampered[20] ^= 1

        with self.assertRaises(ValueError):
            decrypt_bytes(bytes(tampered), self.password)

    def test_truncated_file(self):
        with self.assertRaises(ValueError):
            decrypt_bytes(self.encrypted[:-10], self.password)

if __name__ == "__main__":
    unittest.main()