
import os
import tempfile
import unittest
from cryptography.exceptions import InvalidTag
from files_crypto_gcm import encrypt_file, decrypt_file


class TestAESGCMFileCrypto(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.input_path = os.path.join(self.temp_dir.name, "input.txt")
        self.encrypted_path = os.path.join(self.temp_dir.name, "encrypted.bin")
        self.decrypted_path = os.path.join(self.temp_dir.name, "decrypted.txt")

        with open(self.input_path, "wb") as f:
            f.write(b"Testing AES-GCM file encryption")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_encryption_decryption_round_trip(self):
        password = b"test_password"

        encrypt_file(self.input_path, self.encrypted_path, password)
        decrypt_file(self.encrypted_path, self.decrypted_path, password)

        with open(self.input_path, "rb") as f:
            original = f.read()

        with open(self.decrypted_path, "rb") as f:
            decrypted = f.read()

        self.assertEqual(original, decrypted)

    def test_wrong_password(self):
        encrypt_file(self.input_path, self.encrypted_path, b"correct_password")

        with self.assertRaises(InvalidTag):
            decrypt_file(
                self.encrypted_path,
                self.decrypted_path,
                b"wrong_password"
            )

    def test_ciphertext_tampering(self):
        encrypt_file(self.input_path, self.encrypted_path, b"test_password")

        with open(self.encrypted_path, "rb") as f:
            data = bytearray(f.read())

        data[36] ^= 1

        with open(self.encrypted_path, "wb") as f:
            f.write(data)

        with self.assertRaises(InvalidTag):
            decrypt_file(
                self.encrypted_path,
                self.decrypted_path,
                b"test_password"
            )

    def test_header_tampering(self):
        encrypt_file(self.input_path, self.encrypted_path, b"test_password")

        with open(self.encrypted_path, "rb") as f:
            data = bytearray(f.read())

        data[8] ^= 1

        with open(self.encrypted_path, "wb") as f:
            f.write(data)

        with self.assertRaises(InvalidTag):
            decrypt_file(
                self.encrypted_path,
                self.decrypted_path,
                b"test_password"
            )

    def test_truncated_file(self):
        with open(self.encrypted_path, "wb") as f:
            f.write(b"FTGCM001")

        with self.assertRaises(ValueError):
            decrypt_file(
                self.encrypted_path,
                self.decrypted_path,
                b"test_password"
            )
    def test_failed_decryption_does_not_create_output(self):
        encrypt_file(self.input_path, self.encrypted_path, b"correct_password")

        with self.assertRaises(InvalidTag):
            decrypt_file(
                self.encrypted_path,
                self.decrypted_path,
                b"wrong_password"
            )

        self.assertFalse(os.path.exists(self.decrypted_path))