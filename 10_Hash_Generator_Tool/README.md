# 10 · Hash Generator Tool

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Cryptography  |  **Stack:** Python 3 hashlib, hmac

> Generate MD5/SHA hashes for input data

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Hashes fingerprint data and are used for integrity checks, digital signatures and malware IDs. This tool computes 9 algorithms and an HMAC for text or files and verifies expected values.

## Key concepts

- **Hash function**: any input → fixed-size digest
- **Avalanche effect**: 1 bit changed → completely different hash
- **Broken hashes**: MD5 and SHA-1 have known collisions
- **HMAC**: a keyed hash that also proves who sent it

## How it works

1. **Input**: Text or a file read in 64 KB chunks
2. **Hash**: Update all selected algorithms in one pass
3. **Display**: Show each digest with its bit length and warnings
4. **HMAC**: Optional keyed HMAC-SHA256
5. **Verify**: Constant-time compare with the expected hash

## Files

| File | Purpose |
|---|---|
| `hash_generator.py` | hash_bytes_stream(), file_chunks(), verify |

## How to run

```bash
cd 10_Hash_Generator_Tool
pip install -r requirements.txt   # if not already installed
python3 hash_generator.py -t hello
python3 hash_generator.py -f ubuntu.iso -a sha256 --verify <hash>
```

## Security lessons / defences

- Use SHA-256 or SHA-3 for integrity
- Never store passwords with plain hashes
- Verify download checksums

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
