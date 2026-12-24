/* start.S - entry point mínimo para los programas de prueba en C sin libc */
.section .text
.global _start
_start:
    xor %rbp, %rbp
    mov (%rsp), %rdi          /* argc */
    lea 8(%rsp), %rsi         /* argv */
    lea 16(%rsp,%rdi,8), %rdx /* envp */
    and $-16, %rsp
    call main
    mov %eax, %edi
    mov $231, %rax            /* exit_group */
    syscall
.section .note.GNU-stack,"",@progbits
