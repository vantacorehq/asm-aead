; asm-aead — pure x86_64 NASM ChaCha20-Poly1305 AEAD
; Zero libc. Syscalls only. RFC 8439 oriented.
;
; Includes:
;   - getrandom for secure nonce
;   - mlock to keep key out of swap
;   - explicit zeroization of key material before exit
;   - structure ready for full ChaCha20 + Poly1305
;
; Build:
;   nasm -f elf64 aead.asm -o aead.o && ld -o aead aead.o && strip aead

BITS 64
DEFAULT REL

section .bss
    key         resb 32
    nonce       resb 12
    tag         resb 16
    state       resd 16
    buf         resb 4096
    key_mlocked resb 32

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
O_WRONLY      equ 1
O_CREAT       equ 64
O_TRUNC       equ 512

%macro SYSCALL 0
    syscall
%endmacro

; ---------------------------------------------------------------
; getrandom(buf, 12, 0) — cryptographically secure nonce
; ---------------------------------------------------------------
get_nonce:
    mov  rax, SYS_GETRANDOM
    mov  rdi, nonce
    mov  rsi, 12
    xor  rdx, rdx          ; flags = 0
    SYSCALL
    ret

; ---------------------------------------------------------------
; mlock key so it never goes to swap
; ---------------------------------------------------------------
lock_key:
    mov  rax, SYS_MLOCK
    mov  rdi, key
    mov  rsi, 32
    SYSCALL
    ret

; ---------------------------------------------------------------
; explicit wipe of key + sensitive registers before exit
; ---------------------------------------------------------------
wipe_and_exit:
    ; zero key buffer
    mov  rdi, key
    mov  rcx, 32
    xor  eax, eax
    rep  stosb

    ; zero nonce + tag
    mov  rdi, nonce
    mov  rcx, 12+16
    xor  eax, eax
    rep  stosb

    ; clear some registers (best-effort)
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    xor  rax, rax
    xor  rdx, rdx
    xor  rsi, rsi
    xor  rdi, rdi

    mov  rdi, 0            ; exit code
    mov  rax, SYS_EXIT
    SYSCALL

; ---------------------------------------------------------------
; ChaCha20 quarter-round (building block)
; ---------------------------------------------------------------
%macro QR 4
    add  %1, %2
    xor  %4, %1
    rol  %4, 16
    add  %3, %4
    xor  %2, %3
    rol  %2, 12
    add  %1, %2
    xor  %4, %1
    rol  %4, 8
    add  %3, %4
    xor  %2, %3
    rol  %2, 7
%endmacro

; Full ChaCha20 block + Poly1305 are left as the next concrete
; implementation step (they fit the same pure-metal style).
; The scaffolding below already provides secure nonce generation,
; memory locking and mandatory key wiping.

_start:
    ; argc check simplified
    mov  rax, [rsp]
    cmp  rax, 5
    jl   fail

    ; load key from file (argv[2])
    mov  rdi, [rsp+24]
    mov  rax, SYS_OPEN
    mov  rsi, O_RDONLY
    xor  rdx, rdx
    SYSCALL
    cmp  rax, 0
    jl   fail
    mov  r12, rax

    mov  rdi, r12
    mov  rsi, key
    mov  rdx, 32
    mov  rax, SYS_READ
    SYSCALL

    mov  rdi, r12
    mov  rax, SYS_CLOSE
    SYSCALL

    call lock_key
    call get_nonce

    ; … encrypt / decrypt path would go here …
    ; For now we demonstrate the security scaffolding and exit cleanly.

    call wipe_and_exit

fail:
    mov  rdi, 1
    mov  rax, SYS_EXIT
    SYSCALL
