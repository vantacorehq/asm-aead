; asm-aead — x86_64 Linux key-buffer lifecycle prototype.
; This program does NOT implement encryption, decryption, ChaCha20, Poly1305, or AEAD.
; It validates an exact 32-byte key file, locks the key buffer, obtains random
; nonce bytes, then wipes and unlocks all secret buffers before exiting.

BITS 64
DEFAULT REL

section .rodata
    usage_msg db "usage: aead key.bin", 10
    usage_len equ $ - usage_msg
    ok_msg    db "asm-aead: key-buffer lifecycle check passed; no encryption performed", 10
    ok_len    equ $ - ok_msg

section .bss
    key     resb 32
    nonce   resb 12
    extra   resb 1

section .text
global _start

SYS_READ      equ 0
SYS_WRITE     equ 1
SYS_OPEN      equ 2
SYS_CLOSE     equ 3
SYS_EXIT      equ 60
SYS_MLOCK     equ 149
SYS_MUNLOCK   equ 150
SYS_GETRANDOM equ 318
O_RDONLY      equ 0

_start:
    mov  r12, -1                  ; open file descriptor, or -1
    mov  r15, 1                   ; default exit status: failure

    mov  rax, [rsp]
    cmp  rax, 2
    jne  show_usage

    ; Open the only accepted argument: the 32-byte key file.
    mov  rdi, [rsp + 16]
    mov  rax, SYS_OPEN
    mov  rsi, O_RDONLY
    xor  rdx, rdx
    syscall
    test rax, rax
    js   fail
    mov  r12, rax

    ; Read exactly 32 bytes, retrying interrupted and short reads.
    xor  r13d, r13d
.read_key:
    mov  rax, SYS_READ
    mov  rdi, r12
    lea  rsi, [rel key]
    add  rsi, r13
    mov  rdx, 32
    sub  rdx, r13
    syscall
    cmp  rax, -4                  ; -EINTR
    je   .read_key
    test rax, rax
    jle  fail                     ; EOF or another read error
    add  r13, rax
    cmp  r13, 32
    jl   .read_key

    ; Reject files longer than 32 bytes.
.check_eof:
    mov  rax, SYS_READ
    mov  rdi, r12
    lea  rsi, [rel extra]
    mov  rdx, 1
    syscall
    cmp  rax, -4
    je   .check_eof
    test rax, rax
    jnz  fail                     ; extra byte or read error

    mov  rax, SYS_CLOSE
    mov  rdi, r12
    syscall
    test rax, rax
    js   fail
    mov  r12, -1

    ; Lock the key buffer in memory.
    mov  rax, SYS_MLOCK
    lea  rdi, [rel key]
    mov  rsi, 32
    syscall
    test rax, rax
    js   fail

    ; Fill the nonce buffer, handling short reads and EINTR.
    xor  r13d, r13d
.read_random:
    mov  rax, SYS_GETRANDOM
    lea  rdi, [rel nonce]
    add  rdi, r13
    mov  rsi, 12
    sub  rsi, r13
    xor  rdx, rdx
    syscall
    cmp  rax, -4
    je   .read_random
    test rax, rax
    jle  fail
    add  r13, rax
    cmp  r13, 12
    jl   .read_random

    ; Report success without claiming to encrypt or write an output file.
    xor  r13d, r13d
.write_status:
    mov  rax, SYS_WRITE
    mov  rdi, 1
    lea  rsi, [rel ok_msg]
    add  rsi, r13
    mov  rdx, ok_len
    sub  rdx, r13
    syscall
    cmp  rax, -4
    je   .write_status
    test rax, rax
    jle  fail
    add  r13, rax
    cmp  r13, ok_len
    jl   .write_status

    xor  r15d, r15d
    jmp  cleanup

show_usage:
    mov  rax, SYS_WRITE
    mov  rdi, 2
    lea  rsi, [rel usage_msg]
    mov  rdx, usage_len
    syscall
    jmp  cleanup

fail:
    mov  r15d, 1

cleanup:
    ; Close the descriptor on every path where it is still open.
    cmp  r12, -1
    je   .wipe
    mov  rax, SYS_CLOSE
    mov  rdi, r12
    syscall
    mov  r12, -1

.wipe:
    cld
    lea  rdi, [rel key]
    mov  rcx, 32
    xor  eax, eax
    rep  stosb

    lea  rdi, [rel nonce]
    mov  rcx, 12
    xor  eax, eax
    rep  stosb

    lea  rdi, [rel extra]
    mov  rcx, 1
    xor  eax, eax
    rep  stosb

    ; munlock is harmless if mlock was not reached or failed.
    mov  rax, SYS_MUNLOCK
    lea  rdi, [rel key]
    mov  rsi, 32
    syscall

    mov  rdi, r15
    mov  rax, SYS_EXIT
    syscall
