"""Key generation helpers."""

from __future__ import annotations

import secrets
import string


def random_passphrase(length: int = 32) -> str:
    alphabet = string.ascii_letters + string.digits + "-_"
    return "".join(secrets.choice(alphabet) for _ in range(length))
