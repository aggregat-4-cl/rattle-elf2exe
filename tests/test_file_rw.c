/* test_file_rw.c - crear, escribir, releer, verificar y borrar un archivo. */
typedef unsigned long usize;
typedef long isize;

static isize sys_write(int fd, const void *buf, usize len) {
    isize ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(1), "D"((isize)fd), "S"(buf), "d"(len)
                     : "rcx", "r11", "memory");
    return ret;
}
static isize sys_openat(int dirfd, const char *path, int flags, int mode) {
    isize ret;
    register isize r10 __asm__("r10") = (isize)mode;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(257), "D"((isize)dirfd), "S"(path), "d"((isize)flags),
                       "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}
static isize sys_read(int fd, void *buf, usize len) {
    isize ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(0), "D"((isize)fd), "S"(buf), "d"(len)
                     : "rcx", "r11", "memory");
    return ret;
}
static isize sys_close(int fd) {
    isize ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(3), "D"((isize)fd)
                     : "rcx", "r11", "memory");
    return ret;
}
static isize sys_unlinkat(int dirfd, const char *path, int flags) {
    isize ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(263), "D"((isize)dirfd), "S"(path), "d"((isize)flags)
                     : "rcx", "r11", "memory");
    return ret;
}
static isize sys_exit_group(int code) {
    isize ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(231), "D"((isize)code)
                     : "rcx", "r11", "memory");
    return ret;
}
static usize cstrlen(const char *s) {
    usize n = 0;
    while (s[n]) n++;
    return n;
}
static void print(const char *s) { sys_write(1, s, cstrlen(s)); }

int main(int argc, char **argv) {
    const char *path = (argc > 1) ? argv[1] : "rattle_file_rw.txt";
    const char *data = "contenido-de-prueba-1234567890";
    const usize len = 30;
    isize fd = sys_openat(-100, path, 0x241 /* O_WRONLY|O_CREAT|O_TRUNC */, 0644);
    if (fd < 0) {
        print("FILE_RW_FAIL_OPEN_W\n");
        sys_exit_group(31);
    }
    if (sys_write((int)fd, data, len) != (isize)len) {
        print("FILE_RW_FAIL_WRITE\n");
        sys_exit_group(32);
    }
    sys_close((int)fd);

    fd = sys_openat(-100, path, 0 /* O_RDONLY */, 0);
    if (fd < 0) {
        print("FILE_RW_FAIL_OPEN_R\n");
        sys_exit_group(33);
    }
    char buf[64];
    isize n = sys_read((int)fd, buf, sizeof(buf));
    sys_close((int)fd);
    if (n != (isize)len) {
        print("FILE_RW_FAIL_READ_LEN\n");
        sys_exit_group(34);
    }
    for (usize i = 0; i < len; i++) {
        if (buf[i] != data[i]) {
            print("FILE_RW_FAIL_COMPARE\n");
            sys_exit_group(35);
        }
    }
    if (sys_unlinkat(-100, path, 0) < 0) {
        print("FILE_RW_FAIL_UNLINK\n");
        sys_exit_group(36);
    }
    print("FILE_RW_OK\n");
    sys_exit_group(0);
    return 0;
}
