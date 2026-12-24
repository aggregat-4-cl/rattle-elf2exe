/* test_syscall.S - ELF x86-64 estático sin libc.
 * Prueba syscalls directas: write(1,...), lectura de argv[1],
 * openat/write/close de un archivo relativo y exit_group(42).
 */
.section .rodata
msg:
    .ascii "Hola desde ELF x86-64 syscalls directos\n"
.set msg_len, . - msg
argv_msg:
    .ascii "argv1="
.set argv_msg_len, . - argv_msg
ok_msg:
    .ascii "archivo creado con openat/write/close\n"
.set ok_msg_len, . - ok_msg
newline:
    .ascii "\n"
filename:
    .asciz "rattle_test_output.txt"
content:
    .ascii "creado con openat/write/close\n"
.set content_len, . - content

.section .text
.global _start
_start:
    mov (%rsp), %r12          /* argc */
    mov 8(%rsp), %r13         /* argv[0] */

    /* write(1, msg, msg_len) */
    mov $1, %rax
    mov $1, %rdi
    lea msg(%rip), %rsi
    mov $msg_len, %rdx
    syscall

    /* Si hay argv[1], imprimirlo antecedido por "argv1=" */
    cmp $2, %r12
    jl .L_no_arg
    mov 16(%rsp), %r14        /* argv[1] */

    mov $1, %rax
    mov $1, %rdi
    lea argv_msg(%rip), %rsi
    mov $argv_msg_len, %rdx
    syscall

    xor %rcx, %rcx
.L_strlen:
    cmpb $0, (%r14, %rcx)
    je .L_strlen_done
    inc %rcx
    jmp .L_strlen
.L_strlen_done:
    mov $1, %rax
    mov $1, %rdi
    mov %r14, %rsi
    mov %rcx, %rdx
    syscall

    mov $1, %rax
    mov $1, %rdi
    lea newline(%rip), %rsi
    mov $1, %rdx
    syscall

.L_no_arg:
    /* fd = openat(AT_FDCWD, filename, O_WRONLY|O_CREAT|O_TRUNC, 0644) */
    mov $257, %rax
    mov $-100, %rdi
    lea filename(%rip), %rsi
    mov $0x241, %rdx
    mov $0644, %r10
    syscall
    test %rax, %rax
    js .L_fail
    mov %rax, %r15            /* fd */

    /* write(fd, content, content_len) */
    mov $1, %rax
    mov %r15, %rdi
    lea content(%rip), %rsi
    mov $content_len, %rdx
    syscall
    test %rax, %rax
    js .L_fail

    /* close(fd) */
    mov $3, %rax
    mov %r15, %rdi
    syscall

    /* Mensaje de éxito */
    mov $1, %rax
    mov $1, %rdi
    lea ok_msg(%rip), %rsi
    mov $ok_msg_len, %rdx
    syscall

    /* exit_group(42) */
    mov $231, %rax
    mov $42, %rdi
    syscall

.L_fail:
    mov $231, %rax
    mov $1, %rdi
    syscall

.section .note.GNU-stack,"",@progbits
