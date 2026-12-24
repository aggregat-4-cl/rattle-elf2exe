/* test_argv_env.c - imprime argv y el valor de la variable RATTLE_TEST. */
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

static int cstrncmp(const char *a, const char *b, usize n) {
    for (usize i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca != cb) return (int)ca - (int)cb;
        if (!ca) return 0;
    }
    return 0;
}

static void print(const char *s) { sys_write(1, s, cstrlen(s)); }

static void print_uint(unsigned int v) {
    char buf[16];
    int i = 0;
    if (v == 0) {
        buf[i++] = '0';
    } else {
        char tmp[16];
        int j = 0;
        while (v > 0) {
            tmp[j++] = (char)('0' + (v % 10));
            v /= 10;
        }
        while (j > 0) buf[i++] = tmp[--j];
    }
    sys_write(1, buf, (usize)i);
}

int main(int argc, char **argv, char **envp) {
    print("ARGC=");
    print_uint((unsigned int)argc);
    print("\n");
    for (int i = 1; i < argc; i++) {
        print("ARG[");
        print_uint((unsigned int)i);
        print("]=");
        print(argv[i]);
        print("\n");
    }

    const char *prefix = "RATTLE_TEST=";
    const usize plen = 12;
    const char *found = 0;
    for (char **e = envp; e && *e; e++) {
        if (cstrncmp(*e, prefix, plen) == 0) {
            found = *e + plen;
            break;
        }
    }
    print("RATTLE_TEST=");
    print(found ? found : "MISSING");
    print("\n");

    sys_exit_group(found ? 0 : 5);
    return 0;
}
