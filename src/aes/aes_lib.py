"""PyCryptodome-backed AES-CBC implementation."""

from __future__ import annotations

import base64
import os

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Util.Padding import pad, unpad

BLOCK_SIZE = 16


def normalize_key(key: str | bytes) -> bytes:
    key_bytes = key.encode("utf-8") if isinstance(key, str) else key
    digest = SHA256.new(key_bytes).digest()
    return digest[:16]


def encrypt_bytes(data: bytes, key: str | bytes, iv: bytes | None = None) -> bytes:
    iv = iv or os.urandom(BLOCK_SIZE)
    cipher = AES.new(normalize_key(key), AES.MODE_CBC, iv)
    return iv + cipher.encrypt(pad(data, BLOCK_SIZE))


def decrypt_bytes(payload: bytes, key: str | bytes) -> bytes:
    iv, ciphertext = payload[:BLOCK_SIZE], payload[BLOCK_SIZE:]
    cipher = AES.new(normalize_key(key), AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), BLOCK_SIZE)


def encrypt_text(text: str, key: str | bytes) -> str:
    return base64.b64encode(encrypt_bytes(text.encode("utf-8"), key)).decode("ascii")


def decrypt_text(token: str, key: str | bytes) -> str:
    return decrypt_bytes(base64.b64decode(token), key).decode("utf-8")
