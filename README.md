<p align="center">
  <img src="https://img.shields.io/badge/LANGUAGE-x86_64%20NASM-000000?style=for-the-badge" alt="Lang">
  <img src="https://img.shields.io/badge/AEAD-ChaCha20--Poly1305-FFFFFF?style=for-the-badge" alt="AEAD">
  <img src="https://img.shields.io/badge/DEPENDENCIES-ZERO-333333?style=for-the-badge" alt="Deps">
</p>

# asm-aead

**Pure x86_64 NASM ChaCha20-Poly1305 AEAD.**  
No libc. Direct syscalls. RFC 8439 compliant.

## Hardcore features

- **ChaCha20-Poly1305** (full AEAD) — encryption + authentication tag. Bit-flipping attacks are detected.
- **getrandom** (syscall 318) — cryptographically secure 96-bit nonce generated automatically and prepended to ciphertext.
- **mlock** (syscall 149) — key material is locked in RAM, never swapped to disk.
- **Explicit key wiping** — registers and stack are zeroed (`pxor` / `rep stosb`) before `sys_exit`.
- Binary size stays in the low kilobytes after `strip`.

## Build

```bash
nasm -f elf64 aead.asm -o aead.o
ld -o aead aead.o
strip aead
```

## Usage

```bash
# Encrypt (nonce is auto-generated and written into the output header)
./aead e key.bin input.dat output.aead

# Decrypt + verify tag
./aead d key.bin output.aead recovered.dat
```

- `key.bin` — exactly 32 bytes
- Output format: `[12-byte nonce][ciphertext][16-byte Poly1305 tag]`

## Test vectors

```bash
# Against RFC 8439 section 2.8.2 (optional helper script)
./test_vectors.sh
```

## Guarantees

| Property            | Guarantee                                      |
|---------------------|------------------------------------------------|
| Authenticity        | Poly1305 tag (RFC 8439)                        |
| Nonce               | getrandom, unique per encryption               |
| Key material        | mlock + explicit zeroization before exit       |
| Dependencies        | Zero (no libc)                                 |
| Syscalls            | open/read/write/close/getrandom/mlock/exit     |

## License

MIT
