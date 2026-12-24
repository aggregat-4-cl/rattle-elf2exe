/* test_mmap_brk.c - ejercita brk, mmap anónimo privado y munmap. */
typedef unsigned long usize;
typedef long isize;

static isize syscall6(isize n, isize a1, isize a2, isize a3, isize a4, isize a5, isize a6) {
    isize ret;
    register isize r10 __asm__("r10") = a4;
    register isize r8 __asm__("r8") = a5;
    register isize r9 __asm__("r9") = a6;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
static isize sys_write(int fd, const void *buf, usize len) {
    return syscall6(1, fd, (isize)buf, (isize)len, 0, 0, 0);
}
static isize sys_exit_group(int code) {
    return syscall6(231, code, 0, 0, 0, 0, 0);
}
static usize cstrlen(const char *s) {
    usize n = 0;
    while (s[n]) n++;
    return n;
}
static void print(const char *s) { sys_write(1, s, cstrlen(s)); }

int main(void) {
    isize base = syscall6(12 /* brk */, 0, 0, 0, 0, 0, 0);
    if (base <= 0) {
        print("MEM_FAIL_BRK0\n");
        sys_exit_group(41);
    }
    isize newbrk = syscall6(12, base + 4096, 0, 0, 0, 0, 0);
    if (newbrk < base + 4096) {
        print("MEM_FAIL_BRK_GROW\n");
        sys_exit_group(42);
    }
    unsigned char *heap = (unsigned char *)base;
    for (int i = 0; i < 4096; i++) heap[i] = (unsigned char)(i * 7 + 3);
    for (int i = 0; i < 4096; i++) {
        if (heap[i] != (unsigned char)(i * 7 + 3)) {
            print("MEM_FAIL_HEAP\n");
            sys_exit_group(43);
        }
    }

    isize addr = syscall6(9 /* mmap */, 0, 4096, 3 /* RW */, 0x22 /* PRIVATE|ANON */,
                         -1, 0);
    if (addr < 0 && addr > -4096) {
        print("MEM_FAIL_MMAP\n");
        sys_exit_group(44);
    }
    unsigned int *p = (unsigned int *)addr;
    for (unsigned int i = 0; i < 1024; i++) p[i] = i ^ 0x5a5a5a5au;
    for (unsigned int i = 0; i < 1024; i++) {
        if (p[i] != (i ^ 0x5a5a5a5au)) {
            print("MEM_FAIL_MMAP_DATA\n");
            sys_exit_group(45);
        }
    }
    if (syscall6(11 /* munmap */, addr, 4096, 0, 0, 0, 0) < 0) {
        print("MEM_FAIL_MUNMAP\n");
        sys_exit_group(46);
    }
    print("MEM_OK\n");
    sys_exit_group(0);
    return 0;
}
