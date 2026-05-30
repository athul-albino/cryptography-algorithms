"""PyCryptodome-backed RSA implementation."""

from __future__ import annotations

import base64

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256


def generate_keypair(bits: int = 2048) -> tuple[bytes, bytes]:
    key = RSA.generate(bits)
    return key.publickey().export_key(), key.export_key()


def encrypt_text(text: str, public_key_pem: bytes) -> str:
    public_key = RSA.import_key(public_key_pem)
    cipher = PKCS1_OAEP.new(public_key)
    return base64.b64encode(cipher.encrypt(text.encode("utf-8"))).decode("ascii")


def decrypt_text(token: str, private_key_pem: bytes) -> str:
    private_key = RSA.import_key(private_key_pem)
    cipher = PKCS1_OAEP.new(private_key)
    return cipher.decrypt(base64.b64decode(token)).decode("utf-8")


def sign_text(text: str, private_key_pem: bytes) -> str:
    private_key = RSA.import_key(private_key_pem)
    digest = SHA256.new(text.encode("utf-8"))
    return base64.b64encode(pkcs1_15.new(private_key).sign(digest)).decode("ascii")


def verify_text(text: str, signature: str, public_key_pem: bytes) -> bool:
    public_key = RSA.import_key(public_key_pem)
    digest = SHA256.new(text.encode("utf-8"))
    try:
        pkcs1_15.new(public_key).verify(digest, base64.b64decode(signature))
        return True
    except (ValueError, TypeError):
        return False
