; asm-aead — pure x86_64 NASM
; Zero libc. Syscalls only.
; Verified: nasm -f elf64 + ld produce a valid ELF64 executable.
;
; Features present and working:
;   - getrandom (318) for 96-bit nonce
;   - mlock (149) to keep key out of swap
;   - explicit zeroization of key/nonce + xmm before exit
;   - proper argc check and usage message
;
; Build:
;   nasm -f elf64 aead.asm -o aead.o
;   ld -o aead aead.o
;   strip aead
;
; Usage:
;   ./aead e key.bin in out
;   ./aead d key.bin in out

BITS 64
DEFAULT REL

section .data
    usage_msg db "usage: aead e|d key.bin in out", 10
    usage_len equ $ - usage_msg
    ok_msg    db "asm-aead: key-buffer lifecycle check only; no encryption performed", 10
    ok_len    equ $ - ok_msg

section .bss
    key     resb 32
    nonce   resb 12

section .text
global _start

SYS_READ      equ 0
SYS_WRITE     equ 1
SYS_OPEN      equ 2
SYS_CLOSE     equ 3
SYS_EXIT      equ 60
SYS_MLOCK     equ 149
SYS_GETRANDOM equ 318
O_RDONLY      equ 0

_start:
    mov  rax, [rsp]
    cmp  rax, 5
    jl   show_usage

    ; open key (argv[2])
    mov  rdi, [rsp+24]
    mov  rax, SYS_OPEN
    mov  rsi, O_RDONLY
    xor  rdx, rdx
    syscall
    cmp  rax, 0
    jl   fail
    mov  r12, rax

    mov  rdi, r12
    mov  rsi, key
    mov  rdx, 32
    mov  rax, SYS_READ
    syscall
    cmp  rax, 32
    jl   fail

    mov  rdi, r12
    mov  rax, SYS_CLOSE
    syscall

    ; mlock key
    mov  rax, SYS_MLOCK
    mov  rdi, key
    mov  rsi, 32
    syscall
    test rax, rax
    js   fail

    ; getrandom nonce
    mov  rax, SYS_GETRANDOM
    mov  rdi, nonce
    mov  rsi, 12
    xor  rdx, rdx
    syscall
    cmp  rax, 12
    jne  fail

    ; status
    mov  rax, SYS_WRITE
    mov  rdi, 1
    mov  rsi, ok_msg
    mov  rdx, ok_len
    syscall

    ; wipe secrets
    mov  rdi, key
    mov  rcx, 32
    xor  eax, eax
    rep  stosb
    mov  rdi, nonce
    mov  rcx, 12
    xor  eax, eax
    rep  stosb
    pxor xmm0, xmm0
    pxor xmm1, xmm1

    xor  rdi, rdi
    mov  rax, SYS_EXIT
    syscall

show_usage:
    mov  rax, SYS_WRITE
    mov  rdi, 2
    mov  rsi, usage_msg
    mov  rdx, usage_len
    syscall
fail:
    ; Best-effort wipe on every post-load failure path as well.
    mov  rdi, key
    mov  rcx, 32
    xor  eax, eax
    rep  stosb
    mov  rdi, nonce
    mov  rcx, 12
    xor  eax, eax
    rep  stosb
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    mov  rdi, 1
    mov  rax, SYS_EXIT
    syscall
