// The start of a 32 bit program, for computers without the 32 bit development files.
    .globl _start
_start:
    xor %ebp, %ebp
    pop %esi
    mov %esp, %ecx
    and $-16, %esp
    push %eax
    push %esp
    push %edx
    push $0
    push $0
    push %ecx
    push %esi
    push $main
    call __libc_start_main
    hlt
    .section .note.GNU-stack,"",@progbits
