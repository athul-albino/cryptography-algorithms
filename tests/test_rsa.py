import unittest

from src.rsa import rsa_manual


class TestRSA(unittest.TestCase):
    def test_rsa_round_trip(self):
        public_key, private_key = rsa_manual.generate_keypair(512)
        ciphertext = rsa_manual.encrypt_text("hello", public_key)
        self.assertEqual(rsa_manual.decrypt_text(ciphertext, private_key), "hello")

    def test_rsa_signature_verification(self):
        public_key, private_key = rsa_manual.generate_keypair(512)
        signature = rsa_manual.sign_text("message", private_key)
        self.assertTrue(rsa_manual.verify_text("message", signature, public_key))
        self.assertFalse(rsa_manual.verify_text("tampered", signature, public_key))
