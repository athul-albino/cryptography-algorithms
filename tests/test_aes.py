import unittest

from src.aes import aes_manual


class TestAES(unittest.TestCase):
    def test_aes_block_known_vector(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        ciphertext = aes_manual.encrypt_block(plaintext, key)
        self.assertEqual(ciphertext.hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(aes_manual.decrypt_block(ciphertext, key), plaintext)

    def test_aes_text_round_trip(self):
        token = aes_manual.encrypt_text("hello cryptography", "mysecretkey")
        self.assertEqual(aes_manual.decrypt_text(token, "mysecretkey"), "hello cryptography")
