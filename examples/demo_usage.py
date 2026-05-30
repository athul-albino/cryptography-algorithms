import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.aes import aes_manual
from src.rsa import rsa_manual
from src.sha import sha_manual


def main():
    message = "hello cryptography"
    key = "mysecretkey"

    encrypted = aes_manual.encrypt_text(message, key)
    decrypted = aes_manual.decrypt_text(encrypted, key)
    print("AES encrypted:", encrypted)
    print("AES decrypted:", decrypted)

    public_key, private_key = rsa_manual.generate_keypair(512)
    rsa_ciphertext = rsa_manual.encrypt_text(message, public_key)
    print("RSA encrypted:", rsa_ciphertext)
    print("RSA decrypted:", rsa_manual.decrypt_text(rsa_ciphertext, private_key))

    print("SHA-256:", sha_manual.sha256(message))


if __name__ == "__main__":
    main()
