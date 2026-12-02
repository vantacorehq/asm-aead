# asm-aead

**x86_64 NASM · Linux syscalls · Key-buffer lifecycle prototype**

**Prototype only — not cryptographic software**

This repository does **not** implement AEAD, ChaCha20, Poly1305, encryption, or decryption. Do not use it to protect data.

The current program validates an exact 32-byte key file, reads random nonce bytes with getrandom, attempts to lock the key buffer with mlock, and wipes and unlocks its buffers before exit. The nonce is not used or written anywhere. No input or output payload files are accepted.

## Build

Linux x86_64 with NASM and binutils:

```bash
nasm -Wall -w-reloc-rel-dword -Werror -f elf64 aead.asm -o aead.o
ld -no-pie -z noexecstack -o aead aead.o
./aead key.bin
```

The key file must contain exactly 32 bytes. Short and oversized files are rejected.

## Tests

```bash
bash test_aead.sh ./aead
```

The regression script checks valid, short, oversized, missing, and omitted key-file arguments.

## Not implemented

- ChaCha20 block function and stream processing
- Poly1305 authenticator
- RFC 8439 AEAD framing and associated-data handling
- Nonce storage and authenticated decryption
- Known-answer tests and tamper-detection tests
- Any encryption or decryption operation

Until those components are implemented and independently tested against RFC 8439 vectors, this repository remains a systems-programming experiment, not cryptographic software.

## License

MIT
