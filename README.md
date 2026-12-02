# asm-aead

<badge label="x86_64 NASM" color="secondary" /> <badge label="Linux syscalls" color="secondary" /> <badge label="Prototype only" color="warning" />

**Important: this repository does not implement AEAD, ChaCha20, Poly1305, encryption, or decryption. Do not use it to protect data.**

The current assembly file is only a small key-buffer lifecycle experiment. It opens a key file, reads 32 bytes, attempts to lock the key buffer with `mlock`, obtains 12 random bytes with `getrandom`, and wipes the buffers before exiting. The nonce is not used or written anywhere. Input and output file arguments are ignored.

The repository name and historical command syntax are not a statement of cryptographic capability. The implementation must not be treated as an AEAD library or encryption tool.

## Build

Linux x86_64 with NASM and binutils:

```bash
nasm -Wall -Werror -f elf64 aead.asm -o aead.o
ld -z noexecstack -o aead aead.o
```

## Current behavior

```bash
./aead e key.bin input.dat output.aead
```

The current prototype only checks that it can read a 32-byte key buffer and obtain random nonce bytes. It does not produce an output file, authenticate ciphertext, or decrypt anything.

## Not implemented

- ChaCha20 block function and stream processing
- Poly1305 authenticator
- RFC 8439 AEAD framing and associated-data handling
- Nonce storage and authenticated decryption
- Known-answer tests and tamper-detection tests
- Complete key-file length validation and robust short-read handling

Until these are implemented and independently tested against RFC 8439 vectors, this repository is a systems-programming experiment, not cryptographic software.

## License

MIT
