# Cryptography Algorithms Implementation (AES, RSA, SHA) in Python

Educational implementations of AES, RSA, and SHA-256 with library-backed versions for comparison. The project is designed for learning, benchmarking, and portfolio or academic demonstration.

> Security note: the manual implementations are for study only. Use reviewed libraries such as PyCryptodome or OpenSSL-backed tooling for real systems.

## Features

- AES-128 encryption and decryption in CBC mode
- RSA key generation, encryption, decryption, signing, and verification
- SHA-256 hashing
- File encryption and decryption support for AES
- CLI interface
- Manual vs library implementation comparison
- Unit tests with `pytest`

## Installation

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## CLI Usage

Run from the repository root:

```bash
python -m src.main --algo aes --mode encrypt --input "hello" --key mysecretkey
python -m src.main --algo aes --mode decrypt --input "<base64-output>" --key mysecretkey

python -m src.main --algo rsa --mode generate
python -m src.main --algo rsa --mode encrypt --input "hello"
python -m src.main --algo rsa --mode decrypt --input "<cipher-int>"

python -m src.main --algo sha --input "hello"
python -m src.main --algo compare --input "hello" --key mysecretkey
```

## File Encryption

```bash
python -m src.main --algo aes --mode encrypt --file examples/sample_text.txt --output encrypted.b64 --key mysecretkey
python -m src.main --algo aes --mode decrypt --file encrypted.b64 --output decrypted.txt --key mysecretkey
```

## Algorithm Notes

### AES

The manual AES module implements AES-128 block encryption and CBC mode with PKCS#7 padding. Keys supplied by users are normalized to 16 bytes using SHA-256 so simple passphrases can be used in demos.

### RSA

The manual RSA module generates probable primes with Miller-Rabin, creates public/private key pairs, and performs textbook modular exponentiation. Textbook RSA is intentionally simple for learning and should not be used directly in production; real systems need padding such as OAEP or PSS.

### SHA-256

The manual SHA module implements the SHA-256 compression function and padding rules. The library module uses Python's `hashlib`.

## OpenSSL Comparison

The project uses PyCryptodome for library-based AES and RSA comparison. OpenSSL can also be called from Python via `subprocess` in future work for cross-tool validation.

## Testing

```bash
pytest
```

## Security Considerations

- Manual cryptography is educational only.
- CBC mode requires unpredictable IVs and authentication in real applications.
- Textbook RSA encryption is not semantically secure.
- Never store private keys or symmetric keys in source control.
- Prefer audited libraries and authenticated modes such as AES-GCM.

## Future Improvements

- Add AES-GCM mode
- Add OpenSSL subprocess comparison commands
- Add Flask web UI
- Add benchmark charts
- Add digital signature examples with RSA-PSS
