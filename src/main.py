"""Command-line interface for AES, RSA, SHA, and comparisons."""

from __future__ import annotations

import argparse
import base64
import json
import time

from src.aes import aes_manual
from src.rsa import rsa_manual
from src.sha import sha_lib, sha_manual
from src.utils.file_handler import read_bytes, write_bytes

DEMO_PUBLIC_KEY: rsa_manual.PublicKey | None = None
DEMO_PRIVATE_KEY: rsa_manual.PrivateKey | None = None


def _time_call(func, *args):
    start = time.perf_counter()
    result = func(*args)
    return result, time.perf_counter() - start


def handle_aes(args: argparse.Namespace) -> None:
    if args.impl == "lib":
        from src.aes import aes_lib

        implementation = aes_lib
    else:
        implementation = aes_manual
    if not args.key:
        raise SystemExit("--key is required for AES")

    if args.file:
        data = read_bytes(args.file)
        if args.mode == "encrypt":
            result = base64.b64encode(implementation.encrypt_bytes(data, args.key))
        elif args.mode == "decrypt":
            result = implementation.decrypt_bytes(base64.b64decode(data), args.key)
        else:
            raise SystemExit("AES mode must be encrypt or decrypt")
        if args.output:
            write_bytes(args.output, result)
        else:
            print(result.decode("utf-8", errors="replace"))
        return

    if args.mode == "encrypt":
        print(implementation.encrypt_text(args.input, args.key))
    elif args.mode == "decrypt":
        print(implementation.decrypt_text(args.input, args.key))
    else:
        raise SystemExit("AES mode must be encrypt or decrypt")


def handle_rsa(args: argparse.Namespace) -> None:
    if args.impl == "lib":
        from src.rsa import rsa_lib

        public_key, private_key = rsa_lib.generate_keypair()
        if args.mode == "generate":
            print(json.dumps({"public_key": public_key.decode(), "private_key": private_key.decode()}, indent=2))
        elif args.mode == "encrypt":
            print(rsa_lib.encrypt_text(args.input, public_key))
        elif args.mode == "decrypt":
            print("Library RSA decrypt requires a persisted private key; use the module API for custom keys.")
        else:
            raise SystemExit("RSA mode must be generate, encrypt, or decrypt")
        return

    if args.mode == "generate":
        public_key, private_key = rsa_manual.generate_keypair(args.bits)
        print(json.dumps({"public": public_key.__dict__, "private": private_key.__dict__}, indent=2))
    elif args.mode == "encrypt":
        global DEMO_PUBLIC_KEY, DEMO_PRIVATE_KEY
        DEMO_PUBLIC_KEY, DEMO_PRIVATE_KEY = rsa_manual.generate_keypair(1024)
        print(rsa_manual.encrypt_text(args.input, DEMO_PUBLIC_KEY))
        print(f"demo_private_key_d={DEMO_PRIVATE_KEY.d}")
        print(f"demo_modulus_n={DEMO_PRIVATE_KEY.n}")
    elif args.mode == "decrypt":
        if args.d is None or args.n is None:
            raise SystemExit("Manual RSA decrypt requires --d and --n from the encryption output")
        print(rsa_manual.decrypt_text(int(args.input), rsa_manual.PrivateKey(args.d, args.n)))
    else:
        raise SystemExit("RSA mode must be generate, encrypt, or decrypt")


def handle_sha(args: argparse.Namespace) -> None:
    implementation = sha_lib if args.impl == "lib" else sha_manual
    print(implementation.sha256(args.input))


def handle_compare(args: argparse.Namespace) -> None:
    if not args.key:
        raise SystemExit("--key is required for comparison")
    manual_aes, manual_aes_time = _time_call(aes_manual.encrypt_text, args.input, args.key)
    manual_sha, manual_sha_time = _time_call(sha_manual.sha256, args.input)
    lib_sha, lib_sha_time = _time_call(sha_lib.sha256, args.input)

    aes_result = {
        "manual_ciphertext": manual_aes,
        "manual_seconds": manual_aes_time,
        "note": "Install requirements to include the PyCryptodome AES comparison.",
    }
    try:
        from src.aes import aes_lib

        lib_aes, lib_aes_time = _time_call(aes_lib.encrypt_text, args.input, args.key)
        aes_result.update({
            "library_ciphertext": lib_aes,
            "library_seconds": lib_aes_time,
            "note": "Ciphertexts differ because each encryption uses a fresh random IV.",
        })
    except ModuleNotFoundError as exc:
        if exc.name != "Crypto":
            raise

    print(json.dumps({
        "aes": aes_result,
        "sha256": {
            "manual_hash": manual_sha,
            "library_hash": lib_sha,
            "match": manual_sha == lib_sha,
            "manual_seconds": manual_sha_time,
            "library_seconds": lib_sha_time,
        },
    }, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Educational cryptography toolkit")
    parser.add_argument("--algo", choices=["aes", "rsa", "sha", "compare"], required=True)
    parser.add_argument("--mode", choices=["encrypt", "decrypt", "generate"])
    parser.add_argument("--input", default="", help="Text input or RSA ciphertext integer")
    parser.add_argument("--key", help="AES key/passphrase")
    parser.add_argument("--impl", choices=["manual", "lib"], default="manual")
    parser.add_argument("--file", help="Input file path for AES file operations")
    parser.add_argument("--output", help="Output file path for AES file operations")
    parser.add_argument("--bits", type=int, default=1024, help="RSA key size for manual key generation")
    parser.add_argument("--d", type=int, help="Manual RSA private exponent")
    parser.add_argument("--n", type=int, help="Manual RSA modulus")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if args.algo == "aes":
        handle_aes(args)
    elif args.algo == "rsa":
        handle_rsa(args)
    elif args.algo == "sha":
        handle_sha(args)
    elif args.algo == "compare":
        handle_compare(args)


if __name__ == "__main__":
    main()
