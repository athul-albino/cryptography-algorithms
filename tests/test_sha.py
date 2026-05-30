import hashlib
import unittest

from src.sha import sha_manual


class TestSHA(unittest.TestCase):
    def test_sha256_matches_hashlib(self):
        for value in ["", "abc", "hello", "cryptography algorithms"]:
            expected = hashlib.sha256(value.encode("utf-8")).hexdigest()
            self.assertEqual(sha_manual.sha256(value), expected)
