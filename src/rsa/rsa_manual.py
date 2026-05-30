"""Educational RSA implementation with Miller-Rabin prime generation."""

from __future__ import annotations

import hashlib
import math
import random
from dataclasses import dataclass


@dataclass(frozen=True)
class PublicKey:
    e: int
    n: int


@dataclass(frozen=True)
class PrivateKey:
    d: int
    n: int


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if b == 0:
        return a, 1, 0
    gcd, x1, y1 = _egcd(b, a % b)
    return gcd, y1, x1 - (a // b) * y1


def mod_inverse(a: int, m: int) -> int:
    gcd, x, _ = _egcd(a, m)
    if gcd != 1:
        raise ValueError("Modular inverse does not exist")
    return x % m


def is_probable_prime(n: int, rounds: int = 10) -> bool:
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    if n in small_primes:
        return True
    if any(n % p == 0 for p in small_primes):
        return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        s += 1
        d //= 2

    for _ in range(rounds):
        a = random.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    while True:
        candidate = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def generate_keypair(bits: int = 1024) -> tuple[PublicKey, PrivateKey]:
    if bits < 512:
        raise ValueError("Use at least 512 bits for demonstration keys")
    e = 65537
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            d = mod_inverse(e, phi)
            return PublicKey(e, n), PrivateKey(d, n)


def encrypt_int(message: int, public_key: PublicKey) -> int:
    if message < 0 or message >= public_key.n:
        raise ValueError("Message integer must be in range [0, n)")
    return pow(message, public_key.e, public_key.n)


def decrypt_int(ciphertext: int, private_key: PrivateKey) -> int:
    return pow(ciphertext, private_key.d, private_key.n)


def encrypt_text(text: str, public_key: PublicKey) -> int:
    message = int.from_bytes(text.encode("utf-8"), "big")
    return encrypt_int(message, public_key)


def decrypt_text(ciphertext: int, private_key: PrivateKey) -> str:
    message = decrypt_int(ciphertext, private_key)
    length = max(1, (message.bit_length() + 7) // 8)
    return message.to_bytes(length, "big").decode("utf-8")


def sign_text(text: str, private_key: PrivateKey) -> int:
    digest = int.from_bytes(hashlib.sha256(text.encode("utf-8")).digest(), "big")
    return pow(digest, private_key.d, private_key.n)


def verify_text(text: str, signature: int, public_key: PublicKey) -> bool:
    digest = int.from_bytes(hashlib.sha256(text.encode("utf-8")).digest(), "big")
    return pow(signature, public_key.e, public_key.n) == digest % public_key.n
