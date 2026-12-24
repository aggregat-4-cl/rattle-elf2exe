/*
 * rattle-elf2exe - Aggregat 4 Linux-to-Win32 Syscall Bridge
 *
 * Cargador ELF64 en memoria y puente de syscalls Linux x86-64 -> Win32,
 * 100% original de Aggregat 4 (Chile). No usa CRT, msvcrt.dll, archivos
 * temporales ni componentes de terceros: todo el ELF se carga, relocaliza
 * y ejecuta en RAM.
 *
 * Modos de ejecucion:
 *  - Windows nativo: las instrucciones `syscall` (0F 05) del ELF se
 *    parchean a `ud2` (0F 0B) y un Vectored Exception Handler (VEH)
 *    emula cada syscall Linux sobre API Win32.
 *  - Wine: se detecta wine_get_version en ntdll.dll y se deja `syscall`
 *    sin parchear para que llegue al kernel Linux anfitrion (passthrough),
 *    lo que permite TLS/FS y syscalls completos sin romper el runtime de
 *    Wine. RATTLE_A4_FORCE_VEH=1 fuerza el camino VEH tambien en Wine.
 *
 * Copyright 2026 Aggregat 4 (Chile)
 * SPDX-License-Identifier: Apache-2.0
 */

#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int8_t s8; typedef int16_t s16; typedef int32_t s32; typedef int64_t s64;

#define PAGE_SZ 4096ULL
#define PF_X 1u
#define PF_W 2u
#define PF_R 4u

/* Linux x86-64 syscall numbers */
#define SYS_read 0
#define SYS_write 1
#define SYS_open 2
#define SYS_close 3
#define SYS_fstat 5
#define SYS_poll 7
#define SYS_lseek 8
#define SYS_mmap 9
#define SYS_mprotect 10
#define SYS_munmap 11
#define SYS_brk 12
#define SYS_rt_sigaction 13
#define SYS_rt_sigprocmask 14
#define SYS_rt_sigreturn 15
#define SYS_ioctl 16
#define SYS_pread64 17
#define SYS_pwrite64 18
#define SYS_readv 19
#define SYS_writev 20
#define SYS_access 21
#define SYS_pipe 22
#define SYS_sched_yield 24
#define SYS_mremap 25
#define SYS_msync 26
#define SYS_madvise 28
#define SYS_dup 32
#define SYS_dup2 33
#define SYS_pause 34
#define SYS_nanosleep 35
#define SYS_getpid 39
#define SYS_exit 60
#define SYS_uname 63
#define SYS_fcntl 72
#define SYS_flock 73
#define SYS_fsync 74
#define SYS_fdatasync 75
#define SYS_truncate 76
#define SYS_ftruncate 77
#define SYS_getdents 78
#define SYS_getcwd 79
#define SYS_chdir 80
#define SYS_fchdir 81
#define SYS_rename 82
#define SYS_mkdir 83
#define SYS_rmdir 84
#define SYS_creat 85
#define SYS_link 86
#define SYS_unlink 87
#define SYS_symlink 88
#define SYS_readlink 89
#define SYS_chmod 90
#define SYS_fchmod 91
#define SYS_chown 92
#define SYS_fchown 93
#define SYS_umask 95
#define SYS_gettimeofday 96
#define SYS_getrlimit 97
#define SYS_sysinfo 99
#define SYS_times 100
#define SYS_getuid 102
#define SYS_getgid 104
#define SYS_geteuid 107
#define SYS_getegid 108
#define SYS_getppid 110
#define SYS_getpgrp 111
#define SYS_getgroups 115
#define SYS_sigaltstack 131
#define SYS_prctl 157
#define SYS_arch_prctl 158
#define SYS_gettid 186
#define SYS_tkill 200
#define SYS_time 201
#define SYS_futex 202
#define SYS_sched_setaffinity 203
#define SYS_sched_getaffinity 204
#define SYS_getdents64 217
#define SYS_set_tid_address 218
#define SYS_clock_getres 229
#define SYS_clock_gettime 228
#define SYS_clock_nanosleep 230
#define SYS_exit_group 231
#define SYS_tgkill 234
#define SYS_openat 257
#define SYS_mkdirat 258
#define SYS_fchownat 260
#define SYS_newfstatat 262
#define SYS_unlinkat 263
#define SYS_renameat 264
#define SYS_linkat 265
#define SYS_symlinkat 266
#define SYS_readlinkat 267
#define SYS_fchmodat 268
#define SYS_faccessat 269
#define SYS_ppoll 271
#define SYS_set_robust_list 273
#define SYS_get_robust_list 274
#define SYS_dup3 292
#define SYS_pipe2 293
#define SYS_prlimit64 302
#define SYS_getrandom 318
#define SYS_statx 332
#define SYS_rseq 334

/* Linux errno values */
#define EPERM 1
#define ENOENT 2
#define EINTR 4
#define EIO 5
#define EBADF 9
#define EAGAIN 11
#define ENOMEM 12
#define EACCES 13
#define EFAULT 14
#define EBUSY 16
#define EEXIST 17
#define ENODEV 19
#define ENOTDIR 20
#define EISDIR 21
#define EINVAL 22
#define ENOTTY 25
#define EPIPE 32
#define ERANGE 34
#define ENOSYS 38
#define ENOTEMPTY 39
#define ELOOP 40
#define ENOTSUP 95
#define ETIMEDOUT 110

/* Linux open flags */
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_ACCMODE 3
#define O_CREAT 0x40
#define O_EXCL 0x80
#define O_TRUNC 0x200
#define O_APPEND 0x400
#define O_NONBLOCK 0x800
#define O_DIRECTORY 0x10000
#define O_NOFOLLOW 0x20000
#define O_CLOEXEC 0x80000

/* Linux mmap/prot flags */
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20

#define AT_FDCWD (-100)
#define AT_EMPTY_PATH 0x1000
#define AT_REMOVEDIR 0x200

#define ARCH_SET_GS 0x1001
#define ARCH_SET_FS 0x1002
#define ARCH_GET_FS 0x1003
#define ARCH_GET_GS 0x1004

/* ------------------------------------------------------------------ */
/* Freestanding helpers (no CRT linked)                                */
/* ------------------------------------------------------------------ */

void *memset(void *dst, int c, size_t n)
{
    u8 *p = (u8 *)dst;
    for (size_t i = 0; i < n; ++i) p[i] = (u8)c;
    return dst;
}

void *memcpy(void *dst, const void *src, size_t n)
{
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

void *memmove(void *dst, const void *src, size_t n)
{
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    if (d < s) { for (size_t i = 0; i < n; ++i) d[i] = s[i]; }
    else if (d > s) { for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1]; }
    return dst;
}

size_t strlen(const char *s)
{
    size_t n = 0;
    while (s[n]) ++n;
    return n;
}

static int str_eq(const char *a, const char *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static int str_starts_with(const char *s, const char *prefix)
{
    while (*prefix) {
        if (*s != *prefix) return 0;
        ++s; ++prefix;
    }
    return 1;
}

static u16 rd16(const u8 *p) { return (u16)p[0] | ((u16)p[1] << 8); }
static u32 rd32(const u8 *p) { return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); }
static u64 rd64(const u8 *p) { return (u64)rd32(p) | ((u64)rd32(p + 4) << 32); }
static void wr32(u8 *p, u32 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24); }
static void wr64(u8 *p, u64 v) { wr32(p, (u32)v); wr32(p + 4, (u32)(v >> 32)); }

static u64 align_down_u64(u64 v, u64 a) { return v & ~(a - 1); }
static u64 align_up_u64(u64 v, u64 a) { return (v + a - 1) & ~(a - 1); }

static void write_stderr(const char *s)
{
    HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
    if (h == NULL || h == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(h, s, (DWORD)strlen(s), &wr, NULL);
}

static void report_error(const char *msg)
{
    write_stderr("rattle-elf2exe bridge: ");
    write_stderr(msg);
    write_stderr("\r\n");
}

static void fatal_error(const char *msg)
{
    report_error(msg);
    ExitProcess(125);
}

/* ------------------------------------------------------------------ */
/* Global bridge state                                                 */
/* ------------------------------------------------------------------ */

#define FD_MAX 512
#define FD_KIND_HANDLE 1
#define FD_KIND_MAPS   2

typedef struct {
    int used;
    int kind;
    HANDLE h;
    u32 flags;
    u8 *mem;
    u64 mem_len;
    u64 mem_pos;
    int append;
} FdEntry;

typedef struct {
    u64 vaddr;
    u64 memsz;
    u64 filesz;
    u64 offset;
    u32 flags;
} LoadSeg;

typedef struct {
    int wine;
    int veh_mode;
    u64 fs_base;
    int fs_set;

    int is_dyn;
    u64 map_base;
    u64 map_size;
    u64 min_vaddr;
    u64 max_vaddr;
    u64 load_bias;
    u64 entry;
    u64 at_phdr;
    u64 phoff;
    u64 phentsize;
    u64 phnum;
    u32 e_type;
    u64 e_entry;

    LoadSeg segs[32];
    int nsegs;

    u64 *patch_addrs;
    u32 patch_count;
    u32 patch_cap;

    FdEntry fds[FD_MAX];

    /* brk heap */
    u8 *brk_base;
    u64 brk_commit;
    u64 brk_cur;
    u64 brk_limit;

    /* futex waiters hint */
    volatile LONG futex_waiters;

    /* TLS / thread */
    u64 tid_ptr;

    /* random function */
    int rand_resolved;
    void *rand_fn;

    /* WaitOnAddress */
    int woa_resolved;
    void *fn_wait_on_address;
    void *fn_wake_single;
    void *fn_wake_all;

    /* guest stack bounds for synthetic maps */
    u64 stack_lo;
    u64 stack_hi;

    /* argv/env/auxv buffers (all in heap-allocated state, no .bss) */
    char *argv[256];
    int argc;
    char *envp[1024];
    int envc;
    u64 guest_argv[256];
    u64 guest_env[1024];
    char cwd_buf[1024];
    char exe_buf[1024];
} BridgeState;

static BridgeState *gp __attribute__((section(".idata"))) = 0;
#define g (*gp)

static u64 current_tid(void) { return (u64)GetCurrentProcessId(); }

#define ENAMETOOLONG_FALLBACK 36
#define ENOSPC_FALLBACK 28

static int errno_from_win32(DWORD e)
{
    switch (e) {
    case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND: return ENOENT;
    case ERROR_ACCESS_DENIED: return EACCES;
    case ERROR_FILE_EXISTS: case ERROR_ALREADY_EXISTS: return EEXIST;
    case ERROR_SHARING_VIOLATION: case ERROR_LOCK_VIOLATION: return EBUSY;
    case ERROR_DIR_NOT_EMPTY: return ENOTEMPTY;
    case ERROR_DIRECTORY: return ENOTDIR;
    case ERROR_NOT_ENOUGH_MEMORY: case ERROR_OUTOFMEMORY: return ENOMEM;
    case ERROR_BROKEN_PIPE: case ERROR_NO_DATA: return EPIPE;
    case ERROR_INVALID_HANDLE: return EBADF;
    case ERROR_INVALID_PARAMETER: return EINVAL;
    case ERROR_FILENAME_EXCED_RANGE: return ENAMETOOLONG_FALLBACK;
    case ERROR_DISK_FULL: case ERROR_HANDLE_DISK_FULL: return ENOSPC_FALLBACK;
    default: return EIO;
    }
}

static void random_bytes(void *buf, size_t len)
{
    if (!g.rand_resolved) {
        g.rand_resolved = 1;
        HMODULE adv = LoadLibraryA("advapi32.dll");
        if (adv) {
            FARPROC p = GetProcAddress(adv, "SystemFunction036");
            if (p) g.rand_fn = (void *)p;
        }
    }
    u8 *out = (u8 *)buf;
    size_t done = 0;
    if (g.rand_fn) {
        typedef BOOLEAN (WINAPI *RtlGenRandomFn)(PVOID, ULONG);
        RtlGenRandomFn fn = (RtlGenRandomFn)g.rand_fn;
        while (done < len) {
            ULONG chunk = (len - done) > 0x7fffffffULL ? 0x7fffffffUL : (ULONG)(len - done);
            if (!fn(out + done, chunk)) break;
            done += chunk;
        }
    }
    if (done < len) {
        u64 seed = GetTickCount64() ^ ((u64)(uintptr_t)&done) ^ ((u64)GetCurrentProcessId() << 32);
        for (; done < len; ++done) {
            seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
            out[done] = (u8)(seed >> 33);
        }
    }
}

/* ------------------------------------------------------------------ */
/* Locate .rattle section in our own PE32+ image                       */
/* ------------------------------------------------------------------ */

static const u8 *find_rattle_section(u64 *out_size)
{
    HMODULE mod = GetModuleHandleA(NULL);
    if (!mod) fatal_error("GetModuleHandleA(NULL) fallo");
    const u8 *base = (const u8 *)mod;
    if (base[0] != 'M' || base[1] != 'Z') fatal_error("imagen sin firma MZ");
    u32 lfanew = rd32(base + 0x3c);
    if (lfanew > 0x10000000u) fatal_error("e_lfanew invalido");
    if (base[lfanew] != 'P' || base[lfanew + 1] != 'E' || base[lfanew + 2] != 0 || base[lfanew + 3] != 0)
        fatal_error("imagen sin firma PE");
    const u8 *coff = base + lfanew + 4;
    u16 nsec = rd16(coff + 2);
    u16 opt_size = rd16(coff + 16);
    const u8 *opt = coff + 20;
    if (rd16(opt) != 0x20b) fatal_error("imagen no es PE32+");
    const u8 *sec = opt + opt_size;
    for (u16 i = 0; i < nsec; ++i) {
        const u8 *s = sec + (u64)i * 40;
        static const char name[8] = { '.', 'r', 'a', 't', 't', 'l', 'e', 0 };
        int match = 1;
        for (int k = 0; k < 8; ++k) if (s[k] != (u8)name[k]) { match = 0; break; }
        if (match) {
            u32 vsize = rd32(s + 8);
            u32 va = rd32(s + 12);
            u32 rsize = rd32(s + 16);
            if (vsize == 0) vsize = rsize;
            if (vsize == 0) fatal_error("seccion .rattle vacia");
            *out_size = vsize;
            return base + va;
        }
    }
    fatal_error("no se encontro la seccion .rattle");
    return NULL;
}

/* ------------------------------------------------------------------ */
/* ELF64 loader                                                        */
/* ------------------------------------------------------------------ */

static u64 symbol_value(const u8 *elf, u64 elf_size, u64 symtab_va, u64 symidx, u64 bias)
{
    (void)elf;
    if (!symtab_va || symidx == 0) return 0;
    u64 addr = symtab_va + symidx * 24;
    /* symtab_va already includes bias and is validated by caller bounds */
    const u8 *p = (const u8 *)(uintptr_t)addr;
    u16 shndx = rd16(p + 6);
    u64 st_value = rd64(p + 8);
    if (shndx == 0) return 0;
    if (shndx == 0xfff1) return st_value; /* SHN_ABS */
    return bias + st_value;
}

static int range_ok(u64 addr, u64 len)
{
    u64 lo = g.map_base;
    u64 hi = g.map_base + g.map_size;
    return addr >= lo && len <= hi - addr;
}

static void apply_rela_table(u64 table_va, u64 total, u64 ent, u64 symtab_va, u64 bias)
{
    if (!table_va || total == 0) return;
    if (ent < 24) ent = 24;
    for (u64 off = 0; off + 24 <= total; off += ent) {
        const u8 *r = (const u8 *)(uintptr_t)(table_va + off);
        u64 r_offset = rd64(r);
        u64 r_info = rd64(r + 8);
        s64 r_addend = (s64)rd64(r + 16);
        u32 type = (u32)(r_info & 0xffffffffu);
        u32 sym = (u32)(r_info >> 32);
        u64 target = bias + r_offset;
        if (!range_ok(target, 8)) continue;
        u64 *loc = (u64 *)(uintptr_t)target;
        if (type == 8) { /* R_X86_64_RELATIVE */
            *loc = bias + (u64)r_addend;
        } else if (type == 37) { /* R_X86_64_IRELATIVE: la resuelve libc/glibc */
            continue;
        } else if (type == 6 || type == 7) { /* GLOB_DAT / JUMP_SLOT */
            u64 S = symbol_value(NULL, 0, symtab_va, sym, bias);
            if (S) *loc = S + (u64)r_addend;
        } else if (type == 1) { /* R_X86_64_64 */
            u64 S = symbol_value(NULL, 0, symtab_va, sym, bias);
            *loc = S + (u64)r_addend;
        }
    }
}

static void apply_rel_table(u64 table_va, u64 total, u64 ent, u64 symtab_va, u64 bias)
{
    if (!table_va || total == 0) return;
    if (ent < 16) ent = 16;
    for (u64 off = 0; off + 16 <= total; off += ent) {
        const u8 *r = (const u8 *)(uintptr_t)(table_va + off);
        u64 r_offset = rd64(r);
        u64 r_info = rd64(r + 8);
        u32 type = (u32)(r_info & 0xffffffffu);
        u32 sym = (u32)(r_info >> 32);
        u64 target = bias + r_offset;
        if (!range_ok(target, 8)) continue;
        u64 *loc = (u64 *)(uintptr_t)target;
        if (type == 8) {
            *loc = *loc + bias;
        } else if (type == 6 || type == 7) {
            u64 S = symbol_value(NULL, 0, symtab_va, sym, bias);
            if (S) *loc = S;
        }
    }
}

static void apply_relr_table(u64 table_va, u64 total, u64 bias)
{
    if (!table_va || total == 0) return;
    u64 where = 0;
    for (u64 off = 0; off + 8 <= total; off += 8) {
        u64 e = rd64((const u8 *)(uintptr_t)(table_va + off));
        if ((e & 1) == 0) {
            where = bias + e;
            if (range_ok(where, 8)) *(u64 *)(uintptr_t)where += bias;
        } else {
            for (int i = 1; i < 64; ++i) {
                if (e & (1ULL << i)) {
                    u64 a = where + (u64)i * 8;
                    if (range_ok(a, 8)) *(u64 *)(uintptr_t)a += bias;
                }
            }
        }
    }
}

static void apply_relocations(const u8 *elf, u64 elf_size)
{
    u64 dyn_va = 0, dyn_sz = 0;
    for (int i = 0; i < g.nsegs; ++i) {
        /* handled via phdr scan below in caller; filled in load_elf */
    }
    /* Search phdrs again for PT_DYNAMIC */
    u64 phoff = rd64(elf + 32);
    u16 phent = rd16(elf + 54), phnum = rd16(elf + 56);
    for (u16 i = 0; i < phnum; ++i) {
        const u8 *ph = elf + phoff + (u64)i * phent;
        if (rd32(ph) == 2) {
            dyn_va = g.load_bias + rd64(ph + 16);
            dyn_sz = rd64(ph + 40);
            break;
        }
    }
    if (!dyn_va) return;
    u64 d_rela = 0, d_relasz = 0, d_relaent = 24;
    u64 d_rel = 0, d_relsz = 0, d_relent = 16;
    u64 d_symtab = 0;
    u64 d_jmprel = 0, d_pltrelsz = 0;
    u64 d_relr = 0, d_relrsz = 0;

    for (u64 off = 0; off + 16 <= dyn_sz && off < 65536; off += 16) {
        const u8 *d = (const u8 *)(uintptr_t)(dyn_va + off);
        u64 tag = rd64(d), val = rd64(d + 8);
        if (tag == 0) break;
        u64 va = val ? (g.load_bias + val) : 0;
        switch (tag) {
        case 5: /* STRTAB */ break;
        case 6: d_symtab = va; break;
        case 7: d_rela = va; break;
        case 8: d_relasz = val; break;
        case 9: d_relaent = val; break;
        case 17: d_rel = va; break;
        case 18: d_relsz = val; break;
        case 19: d_relent = val; break;
        case 20: break; /* PLTREL */
        case 23: d_jmprel = va; break;
        case 2: d_pltrelsz = val; break;
        case 35: d_relrsz = val; break;
        case 36: d_relr = va; break;
        case 37: break; /* RELRENT */
        default: break;
        }
    }
    if (d_rela) apply_rela_table(d_rela, d_relasz, d_relaent, d_symtab, g.load_bias);
    if (d_rel) apply_rel_table(d_rel, d_relsz, d_relent, d_symtab, g.load_bias);
    if (d_jmprel) {
        /* PLT relocations are RELA on x86-64 (DT_PLTREL == 7) */
        apply_rela_table(d_jmprel, d_pltrelsz, 24, d_symtab, g.load_bias);
    }
    if (d_relr) apply_relr_table(d_relr, d_relrsz, g.load_bias);
    (void)elf_size;
}

static void load_elf(const u8 *elf, u64 elf_size)
{
    if (elf_size < 64) fatal_error("payload ELF demasiado pequeno");
    if (elf[0] != 0x7f || elf[1] != 'E' || elf[2] != 'L' || elf[3] != 'F')
        fatal_error("payload sin magia ELF");
    if (elf[4] != 2) fatal_error("ELF no es ELFCLASS64");
    if (elf[5] != 1) fatal_error("ELF no es little-endian");
    if (elf[6] != 1) fatal_error("version ELF no soportada");
    g.e_type = rd16(elf + 16);
    if (rd16(elf + 18) != 0x3e) fatal_error("ELF no es EM_X86_64");
    if (g.e_type != 2 && g.e_type != 3) fatal_error("ELF debe ser ET_EXEC o ET_DYN");
    g.is_dyn = (g.e_type == 3);
    g.e_entry = rd64(elf + 24);
    g.phoff = rd64(elf + 32);
    u16 phentsize = rd16(elf + 54);
    u16 phnum = rd16(elf + 56);
    if (phentsize < 56) fatal_error("e_phentsize invalido");
    if (phnum == 0 || phnum > 128) fatal_error("e_phnum invalido");
    if (g.phoff > elf_size || (u64)phentsize * phnum > elf_size - g.phoff)
        fatal_error("tabla de program headers fuera del ELF");
    g.phentsize = phentsize;
    g.phnum = phnum;

    u64 minv = ~0ULL, maxv = 0;
    g.nsegs = 0;
    for (u16 i = 0; i < phnum; ++i) {
        const u8 *ph = elf + g.phoff + (u64)i * phentsize;
        u32 type = rd32(ph);
        if (type != 1) continue;
        u32 flags = rd32(ph + 4);
        u64 off = rd64(ph + 8);
        u64 vaddr = rd64(ph + 16);
        u64 filesz = rd64(ph + 32);
        u64 memsz = rd64(ph + 40);
        u64 align = rd64(ph + 48);
        if (filesz > elf_size || off > elf_size - filesz) fatal_error("PT_LOAD fuera del ELF");
        if (memsz < filesz) fatal_error("PT_LOAD con memsz < filesz");
        if (g.nsegs >= 32) fatal_error("demasiados PT_LOAD");
        if (memsz == 0) continue;
        u64 lo = align_down_u64(vaddr, PAGE_SZ);
        u64 hi = align_up_u64(vaddr + memsz, PAGE_SZ);
        if (lo < minv) minv = lo;
        if (hi > maxv) maxv = hi;
        LoadSeg *s = &g.segs[g.nsegs++];
        s->vaddr = vaddr; s->filesz = filesz; s->memsz = memsz;
        s->offset = off; s->flags = flags;
        (void)align;
    }
    if (g.nsegs == 0 || maxv <= minv) fatal_error("ELF sin segmentos PT_LOAD");

    g.min_vaddr = minv;
    g.max_vaddr = maxv;
    u64 span = maxv - minv;
    void *base;
    if (g.is_dyn) {
        base = VirtualAlloc(NULL, span, MEM_RESERVE, PAGE_NOACCESS);
    } else {
        u64 want = align_down_u64(minv, 0x10000ULL);
        if (want != minv) fatal_error("ET_EXEC con base no alineada a 64KB");
        base = VirtualAlloc((LPVOID)(uintptr_t)minv, span, MEM_RESERVE, PAGE_NOACCESS);
    }
    if (!base) fatal_error("VirtualAlloc(MEM_RESERVE) fallo");
    g.map_base = (u64)(uintptr_t)base;
    g.map_size = span;
    if (!g.is_dyn && g.map_base != minv) fatal_error("ET_EXEC no se pudo mapear en su direccion");
    g.load_bias = g.map_base - minv;
    if (!VirtualAlloc(base, span, MEM_COMMIT, PAGE_READWRITE))
        fatal_error("VirtualAlloc(MEM_COMMIT) fallo");

    for (int i = 0; i < g.nsegs; ++i) {
        LoadSeg *s = &g.segs[i];
        u8 *dest = (u8 *)(uintptr_t)(g.load_bias + s->vaddr);
        if (s->filesz) memcpy(dest, elf + s->offset, (size_t)s->filesz);
        if (s->memsz > s->filesz) memset(dest + s->filesz, 0, (size_t)(s->memsz - s->filesz));
    }

    /* Compute AT_PHDR: address of program headers as mapped */
    g.at_phdr = 0;
    u64 phtab_len = (u64)phentsize * phnum;
    for (int i = 0; i < g.nsegs; ++i) {
        LoadSeg *s = &g.segs[i];
        if (g.phoff >= s->offset && g.phoff - s->offset <= s->filesz &&
            phtab_len <= s->filesz - (g.phoff - s->offset)) {
            g.at_phdr = g.load_bias + s->vaddr + (g.phoff - s->offset);
            break;
        }
    }
    if (!g.at_phdr) {
        void *copy = VirtualAlloc(NULL, align_up_u64(phtab_len, PAGE_SZ),
                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!copy) fatal_error("no se pudo copiar la tabla de phdrs");
        memcpy(copy, elf + g.phoff, (size_t)phtab_len);
        g.at_phdr = (u64)(uintptr_t)copy;
    }

    if (g.is_dyn) apply_relocations(elf, elf_size);
    g.entry = g.load_bias + g.e_entry;
}

/* ------------------------------------------------------------------ */
/* Minimal x86-64 instruction length decoder (only to find syscalls)   */
/* ------------------------------------------------------------------ */

static int dec_modrm(const u8 *b, size_t pos, size_t end, size_t *out)
{
    if (pos >= end) return 0;
    u8 m = b[pos++];
    u8 mod = m >> 6, rm = m & 7;
    if (mod == 3) { *out = pos; return 1; }
    if (rm == 4) {
        if (pos >= end) return 0;
        u8 sib = b[pos++];
        u8 base = sib & 7;
        if (mod == 0 && base == 5) pos += 4;
        else if (mod == 1) pos += 1;
        else if (mod == 2) pos += 4;
    } else {
        if (mod == 0 && rm == 5) pos += 4;
        else if (mod == 1) pos += 1;
        else if (mod == 2) pos += 4;
    }
    if (pos > end) return 0;
    *out = pos;
    return 1;
}

static int is_imm8_op2(u8 op)
{
    switch (op) {
    case 0x70: case 0x71: case 0x72: case 0x73: case 0xa4: case 0xac:
    case 0xba: case 0xc2: case 0xc4: case 0xc5: case 0xc6: case 0x0f:
        return 1;
    default: return 0;
    }
}

static int is_no_modrm_op2(u8 op)
{
    switch (op) {
    case 0x05: case 0x06: case 0x07: case 0x08: case 0x09: case 0x0b:
    case 0x0e: case 0x30: case 0x31: case 0x32: case 0x33: case 0x34:
    case 0x35: case 0x37: case 0x77: case 0xa2: case 0xaa:
    case 0xc8: case 0xc9: case 0xca: case 0xcb: case 0xcc: case 0xcd:
    case 0xce: case 0xcf:
        return 1;
    default: return 0;
    }
}

static int dec_insn(const u8 *b, size_t start, size_t end, size_t *out_len, int *out_sys)
{
    size_t pos = start;
    int opsize16 = 0, addr32 = 0, rex_w = 0;
    while (pos < end) {
        u8 c = b[pos];
        if (c == 0x66) { opsize16 = 1; pos++; }
        else if (c == 0x67) { addr32 = 1; pos++; }
        else if (c == 0x2e || c == 0x36 || c == 0x3e || c == 0x26 || c == 0x64 ||
                 c == 0x65 || c == 0xf0 || c == 0xf2 || c == 0xf3) { pos++; }
        else if (c >= 0x40 && c <= 0x4f) { if (c & 8) rex_w = 1; pos++; }
        else break;
        if (pos - start > 14) return 0;
    }
    if (pos >= end) return 0;
    u8 op = b[pos++];
#define NEED(n) do { if ((n) > end - pos) return 0; pos += (n); } while (0)
    if (op == 0x0f) {
        if (pos >= end) return 0;
        u8 op2 = b[pos++];
        if (op2 == 0x05) { *out_len = pos - start; *out_sys = 1; return 1; }
        if (op2 == 0x0b) { *out_len = pos - start; *out_sys = 0; return 1; }
        if (op2 == 0x38 || op2 == 0x3a) {
            if (pos >= end) return 0;
            pos++;
            size_t p;
            if (!dec_modrm(b, pos, end, &p)) return 0;
            pos = p;
            if (op2 == 0x3a) NEED(1);
            *out_len = pos - start; *out_sys = 0; return 1;
        }
        if (op2 == 0x0f) {
            size_t p;
            if (!dec_modrm(b, pos, end, &p)) return 0;
            pos = p; NEED(1);
            *out_len = pos - start; *out_sys = 0; return 1;
        }
        if (op2 >= 0x80 && op2 <= 0x8f) { NEED(4); *out_len = pos - start; *out_sys = 0; return 1; }
        if (is_no_modrm_op2(op2)) { *out_len = pos - start; *out_sys = 0; return 1; }
        {
            size_t p;
            if (!dec_modrm(b, pos, end, &p)) return 0;
            pos = p;
            if (is_imm8_op2(op2)) NEED(1);
            *out_len = pos - start; *out_sys = 0; return 1;
        }
    }
    if (op == 0x62) { /* EVEX */
        if (pos + 3 >= end) return 0;
        u8 p0 = b[pos]; pos += 3;
        if (pos >= end) return 0;
        u8 op2 = b[pos++];
        size_t p;
        if (!dec_modrm(b, pos, end, &p)) return 0;
        pos = p;
        u8 mm = p0 & 3;
        if (mm == 3 || (mm == 1 && is_imm8_op2(op2))) NEED(1);
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op == 0xc4 || op == 0xc5) { /* VEX */
        u8 mm;
        if (op == 0xc4) {
            if (pos + 1 >= end) return 0;
            u8 p1 = b[pos++];
            mm = p1 & 0x1f;
        } else {
            if (pos >= end) return 0;
            pos++;
            mm = 1;
        }
        if (pos >= end) return 0;
        u8 op2 = b[pos++];
        if (mm == 1 && op2 == 0x77) {
            *out_len = pos - start; *out_sys = 0; return 1;
        }
        size_t p;
        if (!dec_modrm(b, pos, end, &p)) return 0;
        pos = p;
        if (mm == 3 || (mm == 1 && is_imm8_op2(op2))) NEED(1);
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op < 0x40) {
        u8 low = op & 7;
        if (op == 0x06 || op == 0x07 || op == 0x0e || op == 0x16 || op == 0x17 ||
            op == 0x1e || op == 0x1f || op == 0x27 || op == 0x2f || op == 0x37 || op == 0x3f) {
            *out_len = pos - start; *out_sys = 0; return 1;
        }
        if (low < 4) {
            size_t p;
            if (!dec_modrm(b, pos, end, &p)) return 0;
            pos = p;
            *out_len = pos - start; *out_sys = 0; return 1;
        }
        if (low == 4) { NEED(1); *out_len = pos - start; *out_sys = 0; return 1; }
        if (low == 5) { NEED(opsize16 ? 2 : 4); *out_len = pos - start; *out_sys = 0; return 1; }
        return 0;
    }
    if (op >= 0x50 && op <= 0x5f) { *out_len = pos - start; *out_sys = 0; return 1; }
    if (op == 0x63) {
        size_t p; if (!dec_modrm(b, pos, end, &p)) return 0; pos = p;
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op == 0x68) { NEED(opsize16 ? 2 : 4); *out_len = pos - start; *out_sys = 0; return 1; }
    if (op == 0x69) {
        size_t p; if (!dec_modrm(b, pos, end, &p)) return 0; pos = p;
        NEED(opsize16 ? 2 : 4);
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op == 0x6a) { NEED(1); *out_len = pos - start; *out_sys = 0; return 1; }
    if (op == 0x6b) {
        size_t p; if (!dec_modrm(b, pos, end, &p)) return 0; pos = p;
        NEED(1);
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op >= 0x6c && op <= 0x6f) { *out_len = pos - start; *out_sys = 0; return 1; }
    if (op >= 0x70 && op <= 0x7f) { NEED(1); *out_len = pos - start; *out_sys = 0; return 1; }
    if (op == 0x80 || op == 0x82 || op == 0x83) {
        size_t p; if (!dec_modrm(b, pos, end, &p)) return 0; pos = p;
        NEED(1);
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op == 0x81) {
        size_t p; if (!dec_modrm(b, pos, end, &p)) return 0; pos = p;
        NEED(opsize16 ? 2 : 4);
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op >= 0x84 && op <= 0x8f) {
        size_t p; if (!dec_modrm(b, pos, end, &p)) return 0; pos = p;
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op >= 0x90 && op <= 0x9f) {
        if (op == 0x9a) return 0;
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op >= 0xa0 && op <= 0xa3) {
        NEED(addr32 ? 4 : 8);
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op >= 0xa4 && op <= 0xa7) { *out_len = pos - start; *out_sys = 0; return 1; }
    if (op == 0xa8) { NEED(1); *out_len = pos - start; *out_sys = 0; return 1; }
    if (op == 0xa9) { NEED(opsize16 ? 2 : 4); *out_len = pos - start; *out_sys = 0; return 1; }
    if (op >= 0xaa && op <= 0xaf) { *out_len = pos - start; *out_sys = 0; return 1; }
    if (op >= 0xb0 && op <= 0xb7) { NEED(1); *out_len = pos - start; *out_sys = 0; return 1; }
    if (op >= 0xb8 && op <= 0xbf) {
        NEED(rex_w ? 8 : (opsize16 ? 2 : 4));
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op == 0xc0 || op == 0xc1 || op == 0xc6) {
        size_t p; if (!dec_modrm(b, pos, end, &p)) return 0; pos = p;
        NEED(1);
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op == 0xc7) {
        size_t p; if (!dec_modrm(b, pos, end, &p)) return 0; pos = p;
        NEED(opsize16 ? 2 : 4);
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op == 0xc2 || op == 0xca) { NEED(2); *out_len = pos - start; *out_sys = 0; return 1; }
    if (op == 0xc3 || op == 0xcb || op == 0xc9 || op == 0xcc || op == 0xcf ||
        op == 0xf1 || op == 0xf4 || op == 0xf5 || op == 0xf8 || op == 0xf9 ||
        op == 0xfa || op == 0xfb || op == 0xfc || op == 0xfd) {
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op == 0xc8) { NEED(3); *out_len = pos - start; *out_sys = 0; return 1; }
    if (op == 0xcd) { NEED(1); *out_len = pos - start; *out_sys = 0; return 1; }
    if (op >= 0xd0 && op <= 0xd3) {
        size_t p; if (!dec_modrm(b, pos, end, &p)) return 0; pos = p;
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op == 0xd4 || op == 0xd5 || op == 0xd6 || op == 0xe4 || op == 0xe5 ||
        op == 0xe6 || op == 0xe7) {
        NEED(1);
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op == 0xd7) { *out_len = pos - start; *out_sys = 0; return 1; }
    if (op >= 0xd8 && op <= 0xdf) {
        size_t p; if (!dec_modrm(b, pos, end, &p)) return 0; pos = p;
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op >= 0xe0 && op <= 0xe3) { NEED(1); *out_len = pos - start; *out_sys = 0; return 1; }
    if (op == 0xe8 || op == 0xe9) { NEED(4); *out_len = pos - start; *out_sys = 0; return 1; }
    if (op == 0xeb) { NEED(1); *out_len = pos - start; *out_sys = 0; return 1; }
    if (op >= 0xec && op <= 0xef) { *out_len = pos - start; *out_sys = 0; return 1; }
    if (op == 0xf6 || op == 0xf7) {
        if (pos >= end) return 0;
        u8 reg = (b[pos] >> 3) & 7;
        size_t p; if (!dec_modrm(b, pos, end, &p)) return 0; pos = p;
        if (reg == 0 || reg == 1) NEED(op == 0xf6 ? 1 : (opsize16 ? 2 : 4));
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    if (op == 0xfe || op == 0xff) {
        size_t p; if (!dec_modrm(b, pos, end, &p)) return 0; pos = p;
        *out_len = pos - start; *out_sys = 0; return 1;
    }
    return 0;
#undef NEED
}

static void add_patch_addr(u64 addr)
{
    if (!g.patch_addrs) {
        g.patch_cap = 4096;
        g.patch_addrs = (u64 *)VirtualAlloc(NULL, (u64)g.patch_cap * sizeof(u64),
                                            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!g.patch_addrs) fatal_error("sin memoria para tabla de parches");
    }
    if (g.patch_count >= g.patch_cap) return;
    g.patch_addrs[g.patch_count++] = addr;
}

static void patch_elf_syscalls(void)
{
    for (int i = 0; i < g.nsegs; ++i) {
        LoadSeg *s = &g.segs[i];
        if (!(s->flags & PF_X) || s->filesz == 0) continue;
        u8 *seg = (u8 *)(uintptr_t)(g.load_bias + s->vaddr);
        size_t len = (size_t)s->filesz;
        size_t pos = 0;
        while (pos < len) {
            size_t ilen = 0;
            int is_sys = 0;
            if (dec_insn(seg, pos, len, &ilen, &is_sys) && ilen > 0) {
                if (is_sys && ilen >= 2 && seg[pos + ilen - 2] == 0x0f && seg[pos + ilen - 1] == 0x05) {
                    u64 site = (u64)(uintptr_t)(seg + pos + ilen - 2);
                    add_patch_addr(site);
                    seg[pos + ilen - 2] = 0x0f;
                    seg[pos + ilen - 1] = 0x0b; /* ud2 */
                }
                pos += ilen;
            } else {
                pos++;
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* File descriptor table and Win32 file helpers                        */
/* ------------------------------------------------------------------ */

static void init_fd_table(void)
{
    memset(g.fds, 0, sizeof(g.fds));
    g.fds[0].used = 1; g.fds[0].kind = FD_KIND_HANDLE; g.fds[0].h = GetStdHandle(STD_INPUT_HANDLE);
    g.fds[1].used = 1; g.fds[1].kind = FD_KIND_HANDLE; g.fds[1].h = GetStdHandle(STD_OUTPUT_HANDLE);
    g.fds[2].used = 1; g.fds[2].kind = FD_KIND_HANDLE; g.fds[2].h = GetStdHandle(STD_ERROR_HANDLE);
}

static int fd_install(HANDLE h, u32 flags, int append)
{
    for (int i = 3; i < FD_MAX; ++i) {
        if (!g.fds[i].used) {
            g.fds[i].used = 1;
            g.fds[i].kind = FD_KIND_HANDLE;
            g.fds[i].h = h;
            g.fds[i].flags = flags;
            g.fds[i].append = append;
            g.fds[i].mem = NULL;
            g.fds[i].mem_len = 0;
            g.fds[i].mem_pos = 0;
            return i;
        }
    }
    return -1;
}

static FdEntry *fd_lookup(int fd)
{
    if (fd < 0 || fd >= FD_MAX) return NULL;
    if (!g.fds[fd].used) return NULL;
    return &g.fds[fd];
}

static void build_proc_maps(FdEntry *e)
{
    /* Synthetic /proc/self/maps sufficient for glibc startup parsers. */
    static const char hex[] = "0123456789abcdef";
    u64 reserve = 2048;
    u8 *buf = (u8 *)VirtualAlloc(NULL, reserve, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) { e->mem = NULL; e->mem_len = 0; e->mem_pos = 0; return; }
    u64 w = 0;
    char line[160];
    for (int i = 0; i < g.nsegs && w + 140 < reserve; ++i) {
        LoadSeg *s = &g.segs[i];
        u64 lo = g.load_bias + align_down_u64(s->vaddr, PAGE_SZ);
        u64 hi = g.load_bias + align_up_u64(s->vaddr + s->memsz, PAGE_SZ);
        char perms[5];
        perms[0] = (s->flags & PF_R) ? 'r' : '-';
        perms[1] = (s->flags & PF_W) ? 'w' : '-';
        perms[2] = (s->flags & PF_X) ? 'x' : '-';
        perms[3] = 'p'; perms[4] = 0;
        int n = 0;
        for (int k = 15; k >= 0; --k) line[n++] = hex[(lo >> (k * 4)) & 15];
        line[n++] = '-';
        for (int k = 15; k >= 0; --k) line[n++] = hex[(hi >> (k * 4)) & 15];
        line[n++] = ' ';
        for (int k = 0; k < 4; ++k) line[n++] = perms[k];
        line[n++] = ' ';
        for (int k = 7; k >= 0; --k) line[n++] = '0';
        line[n++] = ' '; line[n++] = '0'; line[n++] = '0'; line[n++] = ':';
        line[n++] = '0'; line[n++] = '0'; line[n++] = ' '; line[n++] = '0';
        line[n++] = '\n';
        for (int k = 0; k < n; ++k) buf[w++] = (u8)line[k];
    }
    if (g.stack_hi && w + 140 < reserve) {
        char *txt = "7ffffffde000-7ffffffff000 rw-p 00000000 00:00 0 [stack]\n";
        for (size_t k = 0; txt[k] && w + 1 < reserve; ++k) buf[w++] = (u8)txt[k];
    }
    e->mem = buf;
    e->mem_len = w;
    e->mem_pos = 0;
}

static int open_impl(const char *path, int flags, int mode)
{
    (void)mode;
    if (!path) return -EFAULT;
    if (str_eq(path, "/proc/self/maps")) {
        int slot = fd_install(NULL, (u32)flags, 0);
        if (slot < 0) return -ENOMEM;
        FdEntry *e = &g.fds[slot];
        e->kind = FD_KIND_MAPS;
        build_proc_maps(e);
        return slot;
    }
    int acc = flags & O_ACCMODE;
    DWORD access = 0;
    if (acc == O_RDONLY) access = GENERIC_READ;
    else if (acc == O_WRONLY) access = GENERIC_WRITE;
    else access = GENERIC_READ | GENERIC_WRITE;
    DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    DWORD disp = OPEN_EXISTING;
    int append = (flags & O_APPEND) != 0;
    if (flags & O_CREAT) {
        if (flags & O_EXCL) disp = CREATE_NEW;
        else if (flags & O_TRUNC) disp = CREATE_ALWAYS;
        else disp = OPEN_ALWAYS;
    } else if (flags & O_TRUNC) {
        disp = TRUNCATE_EXISTING;
    }
    DWORD attrs = FILE_ATTRIBUTE_NORMAL;
    if (flags & O_DIRECTORY) attrs |= FILE_FLAG_BACKUP_SEMANTICS;
    HANDLE h = CreateFileA(path, access, share, NULL, disp, attrs, NULL);
    if (h == INVALID_HANDLE_VALUE) return -errno_from_win32(GetLastError());
    if (append) {
        LARGE_INTEGER zero; zero.QuadPart = 0;
        SetFilePointerEx(h, zero, NULL, FILE_END);
    }
    int slot = fd_install(h, (u32)flags, append);
    if (slot < 0) { CloseHandle(h); return -ENOMEM; }
    return slot;
}

static s64 fd_read(FdEntry *e, void *buf, u64 count)
{
    if (!e) return -EBADF;
    if (e->kind == FD_KIND_MAPS) {
        if (e->mem_pos >= e->mem_len) return 0;
        u64 avail = e->mem_len - e->mem_pos;
        u64 n = count < avail ? count : avail;
        memcpy(buf, e->mem + e->mem_pos, (size_t)n);
        e->mem_pos += n;
        return (s64)n;
    }
    if (e->h == NULL || e->h == INVALID_HANDLE_VALUE) return -EBADF;
    if (count == 0) return 0;
    DWORD got = 0;
    DWORD want = count > 0x7fffffffULL ? 0x7fffffffUL : (DWORD)count;
    if (!ReadFile(e->h, buf, want, &got, NULL)) return -errno_from_win32(GetLastError());
    return (s64)got;
}

static s64 fd_write(FdEntry *e, const void *buf, u64 count)
{
    if (!e) return -EBADF;
    if (e->kind == FD_KIND_MAPS) return -EBADF;
    if (e->h == NULL || e->h == INVALID_HANDLE_VALUE) return -EBADF;
    if (count == 0) return 0;
    if (e->append) {
        LARGE_INTEGER zero; zero.QuadPart = 0;
        SetFilePointerEx(e->h, zero, NULL, FILE_END);
    }
    u64 done = 0;
    const u8 *p = (const u8 *)buf;
    while (done < count) {
        DWORD wr = 0;
        DWORD want = (count - done) > 0x7fffffffULL ? 0x7fffffffUL : (DWORD)(count - done);
        if (!WriteFile(e->h, p + done, want, &wr, NULL)) return -errno_from_win32(GetLastError());
        if (wr == 0) break;
        done += wr;
    }
    return (s64)done;
}

static void fill_stat_from_handle(HANDLE h, u8 *st)
{
    memset(st, 0, 144);
    DWORD type = GetFileType(h);
    u64 size = 0, nlink = 1, ino = 0, dev = 0;
    u32 mode;
    FILETIME at = {0,0}, mt = {0,0}, ct = {0,0};
    if (type == FILE_TYPE_CHAR) {
        mode = 0020000 | 0620; /* S_IFCHR */
    } else if (type == FILE_TYPE_PIPE) {
        mode = 0010000 | 0600; /* S_IFIFO */
    } else if (type == FILE_TYPE_DISK) {
        mode = 0100000 | 0644; /* S_IFREG */
        BY_HANDLE_FILE_INFORMATION info;
        if (GetFileInformationByHandle(h, &info)) {
            size = ((u64)info.nFileSizeHigh << 32) | info.nFileSizeLow;
            nlink = info.nNumberOfLinks ? info.nNumberOfLinks : 1;
            ino = ((u64)info.nFileIndexHigh << 32) | info.nFileIndexLow;
            dev = info.dwVolumeSerialNumber;
            at = info.ftLastAccessTime;
            mt = info.ftLastWriteTime;
            ct = info.ftCreationTime;
        }
    } else {
        mode = 0100000 | 0644;
    }
    wr64(st + 0, dev);
    wr64(st + 8, ino);
    wr64(st + 16, nlink);
    wr32(st + 24, mode);
    wr32(st + 28, 0);
    wr32(st + 32, 0);
    wr32(st + 36, 0);
    wr64(st + 40, 0);
    wr64(st + 48, size);
    wr64(st + 56, 4096);
    wr64(st + 64, (size + 511) / 512);
#define FILL_TS(off, ft) do { \
        u64 t = ((u64)(ft).dwHighDateTime << 32) | (ft).dwLowDateTime; \
        if (t > 116444736000000000ULL) { \
            u64 u = (t - 116444736000000000ULL) / 10000000ULL; \
            wr64(st + (off), u); \
            wr64(st + (off) + 8, ((t - 116444736000000000ULL) % 10000000ULL) * 100); \
        } \
    } while (0)
    FILL_TS(72, at);
    FILL_TS(88, mt);
    FILL_TS(104, ct);
#undef FILL_TS
}

static s64 fd_fstat(FdEntry *e, void *st)
{
    if (!e || !st) return -EFAULT;
    if (e->kind == FD_KIND_MAPS) {
        fill_stat_from_handle(GetStdHandle(STD_INPUT_HANDLE), (u8 *)st);
        wr32((u8 *)st + 24, 0100000 | 0444);
        wr64((u8 *)st + 48, 0);
        return 0;
    }
    if (e->h == NULL || e->h == INVALID_HANDLE_VALUE) return -EBADF;
    fill_stat_from_handle(e->h, (u8 *)st);
    return 0;
}

static s64 stat_path_impl(const char *path, void *st)
{
    if (!path || !st) return -EFAULT;
    HANDLE h = CreateFileA(path, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return -errno_from_win32(GetLastError());
    fill_stat_from_handle(h, (u8 *)st);
    CloseHandle(h);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Memory syscalls: brk, mmap, munmap, mprotect                         */
/* ------------------------------------------------------------------ */

static s64 sys_brk(u64 req)
{
    if (!g.brk_base) {
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        u64 gran = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000;
        u64 reserve = 256ULL * 1024 * 1024;
        void *r = VirtualAlloc(NULL, reserve, MEM_RESERVE, PAGE_NOACCESS);
        if (!r) return 0;
        (void)gran;
        g.brk_base = (u8 *)r;
        g.brk_limit = (u64)(uintptr_t)r + reserve;
        g.brk_cur = (u64)(uintptr_t)r;
        g.brk_commit = 0;
    }
    u64 base = (u64)(uintptr_t)g.brk_base;
    if (req == 0) return g.brk_cur;
    if (req < base || req > g.brk_limit) return g.brk_cur;
    if (req > g.brk_cur) {
        u64 need = align_up_u64(req - base, PAGE_SZ);
        if (need > g.brk_commit) {
            void *p = VirtualAlloc((LPVOID)(uintptr_t)(base + g.brk_commit),
                                   need - g.brk_commit, MEM_COMMIT, PAGE_READWRITE);
            if (!p) return g.brk_cur;
            g.brk_commit = need;
        }
    }
    g.brk_cur = req;
    return g.brk_cur;
}

static DWORD prot_to_win32(u64 prot)
{
    if (prot == PROT_NONE) return PAGE_NOACCESS;
    int r = (prot & PROT_READ) != 0;
    int w = (prot & PROT_WRITE) != 0;
    int x = (prot & PROT_EXEC) != 0;
    if (x) {
        if (w) return PAGE_EXECUTE_READWRITE;
        if (r) return PAGE_EXECUTE_READ;
        return PAGE_EXECUTE;
    }
    if (w) return r ? PAGE_READWRITE : PAGE_READWRITE;
    if (r) return PAGE_READONLY;
    return PAGE_NOACCESS;
}

static s64 sys_mmap(u64 addr, u64 len, u64 prot, u64 flags, u64 fd, u64 offset)
{
    (void)offset;
    if (len == 0) return -EINVAL;
    if (fd != (u64)-1 && !(flags & MAP_ANONYMOUS)) {
        return -ENOSYS; /* file-backed mmap no requerido por los binarios Rattle */
    }
    u64 size = align_up_u64(len, PAGE_SZ);
    if (size < len) return -ENOMEM;
    DWORD wp = prot_to_win32(prot);
    void *p = NULL;
    if (flags & MAP_FIXED) {
        u64 target = align_down_u64(addr, PAGE_SZ);
        if (!target) return -EINVAL;
        p = VirtualAlloc((LPVOID)(uintptr_t)target, size, MEM_COMMIT | MEM_RESERVE, wp);
    } else {
        if (addr) {
            u64 hint = align_down_u64(addr, PAGE_SZ);
            p = VirtualAlloc((LPVOID)(uintptr_t)hint, size, MEM_COMMIT | MEM_RESERVE, wp);
        }
        if (!p) p = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, wp);
    }
    if (!p) return -ENOMEM;
    return (s64)(u64)(uintptr_t)p;
}

static s64 sys_munmap(u64 addr, u64 len)
{
    if (len == 0) return -EINVAL;
    u64 base = align_down_u64(addr, PAGE_SZ);
    u64 size = align_up_u64(addr + len, PAGE_SZ) - base;
    if (VirtualFree((LPVOID)(uintptr_t)base, 0, MEM_RELEASE)) return 0;
    /* Fallback for partial decommit: decommit pages if release failed. */
    if (VirtualFree((LPVOID)(uintptr_t)base, (SIZE_T)size, MEM_DECOMMIT)) return 0;
    return -EINVAL;
}

static s64 sys_mprotect(u64 addr, u64 len, u64 prot)
{
    if (len == 0) return 0;
    u64 base = align_down_u64(addr, PAGE_SZ);
    u64 size = align_up_u64(addr + len, PAGE_SZ) - base;
    DWORD old = 0;
    if (!VirtualProtect((LPVOID)(uintptr_t)base, (SIZE_T)size, prot_to_win32(prot), &old))
        return -ENOMEM;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Time / futex / miscellaneous helpers                                */
/* ------------------------------------------------------------------ */

static void read_clock_time(u64 clk, s64 *sec, s64 *nsec)
{
    if (clk == 0 || clk == 5 || clk == 8) { /* REALTIME / COARSE */
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        u64 t = ((u64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
        if (t < 116444736000000000ULL) t = 116444736000000000ULL;
        u64 rel = t - 116444736000000000ULL;
        *sec = (s64)(rel / 10000000ULL);
        *nsec = (s64)((rel % 10000000ULL) * 100ULL);
    } else if (clk == 2 || clk == 3) {
        FILETIME ct, et, kt, ut;
        HANDLE h = (clk == 2) ? GetCurrentProcess() : GetCurrentThread();
        if (GetProcessTimes(h, &ct, &et, &kt, &ut)) {
            u64 k = ((u64)kt.dwHighDateTime << 32) | kt.dwLowDateTime;
            u64 u = ((u64)ut.dwHighDateTime << 32) | ut.dwLowDateTime;
            u64 total = k + u;
            *sec = (s64)(total / 10000000ULL);
            *nsec = (s64)((total % 10000000ULL) * 100ULL);
        } else { *sec = 0; *nsec = 0; }
    } else {
        LARGE_INTEGER c, f;
        QueryPerformanceCounter(&c);
        QueryPerformanceFrequency(&f);
        if (f.QuadPart <= 0) { *sec = 0; *nsec = 0; return; }
        u64 q = (u64)c.QuadPart, fq = (u64)f.QuadPart;
        *sec = (s64)(q / fq);
        *nsec = (s64)(((q % fq) * 1000000000ULL) / fq);
    }
}

static DWORD timespec_to_ms(const u8 *ts)
{
    if (!ts) return INFINITE;
    s64 sec = (s64)rd64(ts);
    s64 nsec = (s64)rd64(ts + 8);
    if (sec < 0 || nsec < 0) return 0;
    u64 total_ms = (u64)sec * 1000ULL + ((u64)nsec + 999999ULL) / 1000000ULL;
    if (total_ms > 0xfffffffeULL) return 0xfffffffeUL;
    return (DWORD)total_ms;
}

static void sleep_ms(DWORD ms)
{
    if (ms == INFINITE) { Sleep(0xffffffffUL); return; }
    u64 rem = ms;
    while (rem > 0) {
        DWORD chunk = rem > 0x7fffffffULL ? 0x7fffffffUL : (DWORD)rem;
        Sleep(chunk);
        rem -= chunk;
    }
}

static void resolve_wait_on_address(void)
{
    if (g.woa_resolved) return;
    g.woa_resolved = 1;
    HMODULE k = GetModuleHandleA("kernel32.dll");
    if (!k) return;
    g.fn_wait_on_address = (void *)GetProcAddress(k, "WaitOnAddress");
    g.fn_wake_single = (void *)GetProcAddress(k, "WakeByAddressSingle");
    g.fn_wake_all = (void *)GetProcAddress(k, "WakeByAddressAll");
}

static s64 futex_wait(volatile u32 *uaddr, u32 val, u64 timeout_ptr, int bitset_mode)
{
    if (!uaddr) return -EFAULT;
    if (*uaddr != val) return -EAGAIN;
    if (timeout_ptr) {
        u64 ts0 = (u64)(uintptr_t)timeout_ptr;
        s64 sec = (s64)rd64((const u8 *)(uintptr_t)ts0);
        s64 nsec = (s64)rd64((const u8 *)(uintptr_t)(ts0 + 8));
        if (sec < 0 || nsec < 0 || nsec >= 1000000000LL) return -EINVAL;
        if (bitset_mode) {
            s64 csec, cnsec;
            read_clock_time(1, &csec, &cnsec);
            s64 dsec = sec - csec;
            s64 dnsec = nsec - cnsec;
            if (dnsec < 0) { dsec--; dnsec += 1000000000LL; }
            if (dsec < 0 || (dsec == 0 && dnsec <= 0)) return -ETIMEDOUT;
            u64 total_ms = (u64)dsec * 1000ULL + ((u64)dnsec + 999999ULL) / 1000000ULL;
            if (total_ms == 0) return -ETIMEDOUT;
            DWORD ms = total_ms > 0xfffffffeULL ? 0xfffffffeUL : (DWORD)total_ms;
            Sleep(ms);
            return *uaddr == val ? -ETIMEDOUT : 0;
        } else {
            if (sec == 0 && nsec == 0) return -ETIMEDOUT;
            DWORD ms = timespec_to_ms((const u8 *)(uintptr_t)ts0);
            resolve_wait_on_address();
            if (g.fn_wait_on_address) {
                typedef BOOL (WINAPI *WOAFn)(volatile VOID *, PVOID, SIZE_T, DWORD);
                WOAFn fn = (WOAFn)g.fn_wait_on_address;
                fn(uaddr, (PVOID)&val, 4, ms);
            } else {
                Sleep(ms);
            }
            return *uaddr == val ? -ETIMEDOUT : 0;
        }
    }
    resolve_wait_on_address();
    if (g.fn_wait_on_address) {
        typedef BOOL (WINAPI *WOAFn)(volatile VOID *, PVOID, SIZE_T, DWORD);
        WOAFn fn = (WOAFn)g.fn_wait_on_address;
        for (;;) {
            if (*uaddr != val) return 0;
            fn(uaddr, (PVOID)&val, 4, INFINITE);
        }
    }
    /* Fallback: Spin/sleep until value changes. */
    while (*uaddr == val) Sleep(1);
    return 0;
}

static s64 futex_wake(volatile u32 *uaddr, u64 count)
{
    if (!uaddr) return -EFAULT;
    resolve_wait_on_address();
    if (g.fn_wake_single) {
        typedef void (WINAPI *WBAFn)(volatile VOID *);
        if (count == 1) ((WBAFn)g.fn_wake_single)(uaddr);
        else if (g.fn_wake_all) ((WBAFn)g.fn_wake_all)(uaddr);
    }
    return (s64)count;
}

static void write_uname(u8 *buf)
{
    memset(buf, 0, 390);
    static const char *fields[6] = { "Linux", "rattle", "6.0.0", "#1", "x86_64", "(none)" };
    for (int i = 0; i < 6; ++i) {
        size_t n = strlen(fields[i]);
        if (n > 64) n = 64;
        memcpy(buf + i * 65, fields[i], n);
    }
}

/* ------------------------------------------------------------------ */
/* Syscall emulation (Win32)                                           */
/* ------------------------------------------------------------------ */

static s64 emulate_syscall(PCONTEXT ctx)
{
    u64 nr = ctx->Rax;
    u64 a1 = ctx->Rdi, a2 = ctx->Rsi, a3 = ctx->Rdx;
    u64 a4 = ctx->R10, a5 = ctx->R8, a6 = ctx->R9;
    (void)a6;

    switch (nr) {
    case SYS_read:
        return fd_read(fd_lookup((int)a1), (void *)(uintptr_t)a2, a3);
    case SYS_write:
        return fd_write(fd_lookup((int)a1), (const void *)(uintptr_t)a2, a3);
    case SYS_open:
        return open_impl((const char *)(uintptr_t)a1, (int)a2, (int)a3);
    case SYS_openat:
        return open_impl((const char *)(uintptr_t)a2, (int)a3, (int)a4);

    case SYS_close: {
        FdEntry *e = fd_lookup((int)a1);
        if (!e) return -EBADF;
        if (e->kind == FD_KIND_HANDLE && (int)a1 >= 3) {
            if (e->h && e->h != INVALID_HANDLE_VALUE) CloseHandle(e->h);
        }
        e->used = 0;
        e->kind = 0;
        e->h = NULL;
        e->mem = NULL;
        return 0;
    }
    case SYS_lseek: {
        FdEntry *e = fd_lookup((int)a1);
        if (!e || e->kind != FD_KIND_HANDLE) return -EBADF;
        if (e->h == NULL || e->h == INVALID_HANDLE_VALUE) return -EBADF;
        LARGE_INTEGER off; off.QuadPart = (LONGLONG)(s64)a2;
        DWORD method = FILE_BEGIN;
        if (a3 == 1) method = FILE_CURRENT;
        else if (a3 == 2) method = FILE_END;
        else if (a3 != 0) return -EINVAL;
        LARGE_INTEGER res;
        if (!SetFilePointerEx(e->h, off, &res, method)) return -errno_from_win32(GetLastError());
        return (s64)res.QuadPart;
    }
    case SYS_fstat:
        return fd_fstat(fd_lookup((int)a1), (void *)(uintptr_t)a2);
    case SYS_newfstatat: {
        const char *path = (const char *)(uintptr_t)a2;
        if ((a4 & AT_EMPTY_PATH) && path && path[0] == 0)
            return fd_fstat(fd_lookup((int)a1), (void *)(uintptr_t)a3);
        return stat_path_impl(path, (void *)(uintptr_t)a3);
    }
    case SYS_unlink:
        if (!a1) return -EFAULT;
        if (DeleteFileA((const char *)(uintptr_t)a1)) return 0;
        return -errno_from_win32(GetLastError());
    case SYS_unlinkat: {
        const char *path = (const char *)(uintptr_t)a2;
        if (!path) return -EFAULT;
        BOOL ok = (a3 & AT_REMOVEDIR) ? RemoveDirectoryA(path) : DeleteFileA(path);
        if (ok) return 0;
        return -errno_from_win32(GetLastError());
    }
    case SYS_getcwd: {
        u32 cap = sizeof(g.cwd_buf);
        DWORD n = GetCurrentDirectoryA(cap, g.cwd_buf);
        if (n == 0 || n >= cap) return -ERANGE;
        u64 len = (u64)n + 1;
        if (len > a2) return -ERANGE;
        memcpy((void *)(uintptr_t)a1, g.cwd_buf, (size_t)len);
        return (s64)len;
    }
    case SYS_chdir:
        if (!a1) return -EFAULT;
        if (SetCurrentDirectoryA((const char *)(uintptr_t)a1)) return 0;
        return -errno_from_win32(GetLastError());
    case SYS_readlink:
        return -EINVAL;
    case SYS_readlinkat: {
        const char *path = (const char *)(uintptr_t)a2;
        if (!path) return -EFAULT;
        DWORD n = 0;
        if (str_eq(path, "/proc/self/exe")) {
            n = GetModuleFileNameA(NULL, g.exe_buf, sizeof(g.exe_buf));
            if (n == 0 || n >= sizeof(g.exe_buf)) return -ENOENT;
        } else if (str_eq(path, "/proc/self/cwd")) {
            n = GetCurrentDirectoryA(sizeof(g.exe_buf), g.exe_buf);
            if (n == 0) return -ENOENT;
        } else {
            return -EINVAL;
        }
        u64 copy = n;
        if (copy > a4) copy = a4;
        memcpy((void *)(uintptr_t)a3, g.exe_buf, (size_t)copy);
        return (s64)copy;
    }
    case SYS_access:
    case SYS_faccessat: {
        const char *path = (const char *)(uintptr_t)(nr == SYS_access ? a1 : a2);
        if (!path) return -EFAULT;
        if (GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES)
            return -errno_from_win32(GetLastError());
        return 0;
    }
    case SYS_creat: {
        const char *path = (const char *)(uintptr_t)a1;
        return open_impl(path, O_WRONLY | O_CREAT | O_TRUNC, (int)a2);
    }

    case SYS_mmap:
        return sys_mmap(a1, a2, a3, a4, a5, a6);
    case SYS_munmap:
        return sys_munmap(a1, a2);
    case SYS_mprotect:
        return sys_mprotect(a1, a2, a3);
    case SYS_brk:
        return sys_brk(a1);
    case SYS_mremap:
        return -ENOSYS;
    case SYS_msync:
    case SYS_madvise:
        return 0;

    case SYS_arch_prctl:
        if (a1 == ARCH_SET_FS) {
            /* FSGSBASE WRFSBASE r64: F3 48 0F AE /2 */
            u64 base = a2;
            __asm__ volatile(".byte 0xf3,0x48,0x0f,0xae,0xd0" :: "a"(base));
            g.fs_base = base;
            g.fs_set = 1;
            return 0;
        }
        if (a1 == ARCH_GET_FS) {
            if (!a2) return -EFAULT;
            u64 cur = 0;
            __asm__ volatile(".byte 0xf3,0x48,0x0f,0xae,0xc0" : "=a"(cur));
            *(u64 *)(uintptr_t)a2 = cur;
            return 0;
        }
        return -EINVAL;

    case SYS_set_tid_address:
        g.tid_ptr = a1;
        return (s64)current_tid();
    case SYS_set_robust_list:
        return 0;
    case SYS_get_robust_list:
        return -ENOSYS;
    case SYS_rseq:
        return -ENOSYS;
    case SYS_prlimit64:
    case SYS_getrlimit: {
        u64 res = (nr == SYS_prlimit64) ? a2 : a1;
        u64 oldp = (nr == SYS_prlimit64) ? a4 : a2;
        if (oldp) {
            u64 cur = ~0ULL, max = ~0ULL;
            if (res == 3) { cur = 8ULL * 1024 * 1024; max = ~0ULL; } /* RLIMIT_STACK */
            else if (res == 4) { cur = 0; max = ~0ULL; }            /* RLIMIT_CORE */
            else if (res == 7) { cur = 1024; max = 4096; }          /* RLIMIT_NOFILE */
            else if (res == 9) { cur = ~0ULL; max = ~0ULL; }        /* RLIMIT_AS */
            else if (res == 1) { cur = 0; max = 0; }                /* RLIMIT_FSIZE? no */
            wr64((u8 *)(uintptr_t)oldp, cur);
            wr64((u8 *)(uintptr_t)oldp + 8, max);
        }
        return 0;
    }
    case SYS_prctl:
        return 0;
    case SYS_getpid:
        return (s64)GetCurrentProcessId();
    case SYS_gettid:
    case SYS_getppid:
        return (s64)current_tid();
    case SYS_getuid:
    case SYS_getgid:
    case SYS_geteuid:
    case SYS_getegid:
        return 0;
    case SYS_getgroups:
        if (a1 == 0) return 1;
        if (a1 >= 1 && a2) { *(u32 *)(uintptr_t)a2 = 0; return 1; }
        return -EINVAL;
    case SYS_uname:
        if (!a1) return -EFAULT;
        write_uname((u8 *)(uintptr_t)a1);
        return 0;
    case SYS_sysinfo: {
        if (!a1) return -EFAULT;
        u8 *p = (u8 *)(uintptr_t)a1;
        memset(p, 0, 112);
        wr64(p + 0, GetTickCount64() / 1000ULL);
        wr64(p + 32, 8ULL * 1024 * 1024 * 1024);
        wr64(p + 40, 4ULL * 1024 * 1024 * 1024);
        *(u16 *)(void *)(p + 80) = 1;
        wr32(p + 104, 1);
        return 0;
    }
    case SYS_times: {
        if (a1) {
            u8 *p = (u8 *)(uintptr_t)a1;
            memset(p, 0, 32);
            wr64(p, GetTickCount64() / 10ULL);
        }
        return (s64)(GetTickCount64() / 10ULL);
    }
    case SYS_gettimeofday: {
        if (a1) {
            s64 s, ns;
            read_clock_time(0, &s, &ns);
            wr64((u8 *)(uintptr_t)a1, (u64)s);
            wr64((u8 *)(uintptr_t)a1 + 8, (u64)(ns / 1000));
        }
        return 0;
    }
    case SYS_time: {
        s64 s, ns;
        read_clock_time(0, &s, &ns);
        if (a1) *(s64 *)(uintptr_t)a1 = s;
        return s;
    }
    case SYS_clock_gettime: {
        if (!a2) return -EFAULT;
        s64 s, ns;
        read_clock_time(a1, &s, &ns);
        wr64((u8 *)(uintptr_t)a2, (u64)s);
        wr64((u8 *)(uintptr_t)a2 + 8, (u64)ns);
        return 0;
    }
    case SYS_clock_getres: {
        if (a2) {
            wr64((u8 *)(uintptr_t)a2, 0);
            wr64((u8 *)(uintptr_t)a2 + 8, 1);
        }
        return 0;
    }
    case SYS_nanosleep: {
        if (!a1) return -EFAULT;
        DWORD ms = timespec_to_ms((const u8 *)(uintptr_t)a1);
        sleep_ms(ms);
        if (a2) { wr64((u8 *)(uintptr_t)a2, 0); wr64((u8 *)(uintptr_t)a2 + 8, 0); }
        return 0;
    }
    case SYS_clock_nanosleep: {
        if (!a3) return -EFAULT;
        const u8 *ts = (const u8 *)(uintptr_t)a3;
        if (a2 & 1) { /* TIMER_ABSTIME */
            s64 csec, cnsec;
            read_clock_time(a1, &csec, &cnsec);
            s64 dsec = (s64)rd64(ts) - csec;
            s64 dnsec = (s64)rd64(ts + 8) - cnsec;
            if (dnsec < 0) { dsec--; dnsec += 1000000000LL; }
            if (dsec < 0) return 0;
            u64 ms = (u64)dsec * 1000ULL + ((u64)dnsec + 999999ULL) / 1000000ULL;
            if (ms) Sleep(ms > 0xfffffffeULL ? 0xfffffffeUL : (DWORD)ms);
        } else {
            sleep_ms(timespec_to_ms(ts));
        }
        return 0;
    }
    case SYS_sched_yield:
        SwitchToThread();
        return 0;
    case SYS_sched_getaffinity: {
        if (!a3) return -EFAULT;
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        u64 bytes = a2;
        if (bytes > 8) bytes = 8;
        memset((void *)(uintptr_t)a3, 0, (size_t)bytes);
        u32 cpus = si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
        if (cpus > 64) cpus = 64;
        u64 *mask = (u64 *)(uintptr_t)a3;
        if (bytes >= 8) *mask = (cpus == 64) ? ~0ULL : ((1ULL << cpus) - 1);
        else if (bytes > 0) ((u8 *)(uintptr_t)a3)[0] = 1;
        return (s64)bytes;
    }
    case SYS_sched_setaffinity:
        return 0;

    case SYS_futex: {
        volatile u32 *uaddr = (volatile u32 *)(uintptr_t)a1;
        u64 op = a2;
        u64 cmd = op & ~(0x80ULL | 0x100ULL);
        if (cmd == 0 || cmd == 9) {
            if (!uaddr) return -EFAULT;
            return futex_wait(uaddr, (u32)a3, a4, cmd == 9);
        }
        if (cmd == 1 || cmd == 10) return futex_wake(uaddr, a3);
        return -ENOSYS;
    }

    case SYS_rt_sigaction: {
        if (a3) memset((void *)(uintptr_t)a3, 0, 32);
        return 0;
    }
    case SYS_rt_sigprocmask: {
        if (a3) memset((void *)(uintptr_t)a3, 0, 8);
        return 0;
    }
    case SYS_rt_sigreturn:
        return 0;
    case SYS_sigaltstack: {
        if (a2) {
            u8 *p = (u8 *)(uintptr_t)a2;
            wr64(p, 0);
            wr32(p + 8, 2); /* SS_DISABLE */
            wr32(p + 12, 0);
            wr64(p + 16, 0);
        }
        return 0;
    }
    case SYS_tgkill:
    case SYS_tkill:
        return 0;
    case SYS_pause:
        Sleep(0xffffffffUL);
        return -EINTR;

    case SYS_poll: {
        if (!a1) return -EFAULT;
        int n = (int)a2;
        int ready = 0;
        for (int i = 0; i < n; ++i) {
            u8 *p = (u8 *)(uintptr_t)(a1 + (u64)i * 8);
            int fd = (int)rd32(p);
            u16 revents = 0;
            if (fd >= 0) {
                FdEntry *e = fd_lookup(fd);
                if (!e) revents = 0x20; /* POLLNVAL */
                else if (e->kind == FD_KIND_HANDLE &&
                         (e->h == NULL || e->h == INVALID_HANDLE_VALUE)) revents = 0x20;
            }
            if (revents) ready++;
            *(u16 *)(void *)(p + 6) = revents;
        }
        if (!ready && a3 != 0) {
            int timeout = (int)a3;
            if (timeout > 0) Sleep((DWORD)timeout);
        }
        return ready;
    }
    case SYS_ppoll:
        return 0;

    case SYS_ioctl:
        return -ENOTTY;
    case SYS_fcntl: {
        FdEntry *e = fd_lookup((int)a1);
        if (!e) return -EBADF;
        if (a2 == 1) return 0; /* F_GETFD */
        if (a2 == 2) return 0; /* F_SETFD */
        if (a2 == 3) {         /* F_GETFL */
            int acc = e->flags & O_ACCMODE;
            return acc == O_RDONLY ? 0 : (acc == O_WRONLY ? 1 : 2);
        }
        if (a2 == 4) return 0; /* F_SETFL */
        if (a2 == 0 || a2 == 1030) { /* F_DUPFD / F_DUPFD_CLOEXEC */
            if (e->kind != FD_KIND_HANDLE) return -EBADF;
            HANDLE dup = NULL;
            if (!DuplicateHandle(GetCurrentProcess(), e->h, GetCurrentProcess(),
                                 &dup, 0, FALSE, DUPLICATE_SAME_ACCESS))
                return -errno_from_win32(GetLastError());
            int slot = fd_install(dup, e->flags, e->append);
            if (slot < 0) { CloseHandle(dup); return -ENOMEM; }
            return slot;
        }
        return 0;
    }
    case SYS_dup: {
        FdEntry *e = fd_lookup((int)a1);
        if (!e || e->kind != FD_KIND_HANDLE) return -EBADF;
        HANDLE dup = NULL;
        if (!DuplicateHandle(GetCurrentProcess(), e->h, GetCurrentProcess(),
                             &dup, 0, FALSE, DUPLICATE_SAME_ACCESS))
            return -errno_from_win32(GetLastError());
        int slot = fd_install(dup, e->flags, e->append);
        if (slot < 0) { CloseHandle(dup); return -ENOMEM; }
        return slot;
    }
    case SYS_dup2:
    case SYS_dup3: {
        FdEntry *src = fd_lookup((int)a1);
        if (!src || src->kind != FD_KIND_HANDLE) return -EBADF;
        int dstfd = (int)a2;
        if (dstfd < 0 || dstfd >= FD_MAX) return -EBADF;
        FdEntry *dst = &g.fds[dstfd];
        if (dst->used && dstfd >= 3 && dst->kind == FD_KIND_HANDLE &&
            dst->h && dst->h != INVALID_HANDLE_VALUE) CloseHandle(dst->h);
        HANDLE dup = NULL;
        if (!DuplicateHandle(GetCurrentProcess(), src->h, GetCurrentProcess(),
                             &dup, 0, FALSE, DUPLICATE_SAME_ACCESS))
            return -errno_from_win32(GetLastError());
        dst->used = 1; dst->kind = FD_KIND_HANDLE; dst->h = dup;
        dst->flags = src->flags; dst->append = src->append; dst->mem = NULL;
        return dstfd;
    }
    case SYS_pipe:
    case SYS_pipe2: {
        HANDLE r = NULL, w = NULL;
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = NULL; sa.bInheritHandle = FALSE;
        if (!CreatePipe(&r, &w, &sa, 0)) return -errno_from_win32(GetLastError());
        int rf = fd_install(r, O_RDONLY, 0);
        int wf = fd_install(w, O_WRONLY, 0);
        if (rf < 0 || wf < 0) {
            if (rf >= 0) g.fds[rf].used = 0;
            if (wf >= 0) g.fds[wf].used = 0;
            CloseHandle(r); CloseHandle(w);
            return -ENOMEM;
        }
        if (a1) {
            *(int *)(uintptr_t)a1 = rf;
            *(int *)(uintptr_t)(a1 + 4) = wf;
        }
        return 0;
    }
    case SYS_readv:
    case SYS_writev: {
        FdEntry *e = fd_lookup((int)a1);
        if (!e) return -EBADF;
        u64 total = 0;
        u64 iov = a2;
        u64 cnt = a3;
        for (u64 i = 0; i < cnt; ++i) {
            const u8 *iv = (const u8 *)(uintptr_t)(iov + i * 16);
            u64 base = rd64(iv), len = rd64(iv + 8);
            if (!len) continue;
            s64 n = (nr == SYS_readv) ? fd_read(e, (void *)(uintptr_t)base, len)
                                      : fd_write(e, (const void *)(uintptr_t)base, len);
            if (n < 0) return total ? (s64)total : n;
            total += (u64)n;
            if ((u64)n < len) break;
        }
        return (s64)total;
    }
    case SYS_pread64: {
        FdEntry *e = fd_lookup((int)a1);
        if (!e || e->kind != FD_KIND_HANDLE) return -EBADF;
        LARGE_INTEGER zero; zero.QuadPart = 0;
        LARGE_INTEGER oldpos;
        if (!SetFilePointerEx(e->h, zero, &oldpos, FILE_CURRENT)) return -EIO;
        LARGE_INTEGER off; off.QuadPart = (LONGLONG)(s64)a4;
        if (!SetFilePointerEx(e->h, off, NULL, FILE_BEGIN)) return -errno_from_win32(GetLastError());
        s64 n = fd_read(e, (void *)(uintptr_t)a2, a3);
        SetFilePointerEx(e->h, oldpos, NULL, FILE_BEGIN);
        return n;
    }
    case SYS_pwrite64: {
        FdEntry *e = fd_lookup((int)a1);
        if (!e || e->kind != FD_KIND_HANDLE) return -EBADF;
        LARGE_INTEGER zero; zero.QuadPart = 0;
        LARGE_INTEGER oldpos;
        if (!SetFilePointerEx(e->h, zero, &oldpos, FILE_CURRENT)) return -EIO;
        LARGE_INTEGER off; off.QuadPart = (LONGLONG)(s64)a4;
        if (!SetFilePointerEx(e->h, off, NULL, FILE_BEGIN)) return -errno_from_win32(GetLastError());
        s64 n = fd_write(e, (const void *)(uintptr_t)a2, a3);
        SetFilePointerEx(e->h, oldpos, NULL, FILE_BEGIN);
        return n;
    }

    case SYS_ftruncate:
    case SYS_truncate: {
        HANDLE h;
        if (nr == SYS_ftruncate) {
            FdEntry *e = fd_lookup((int)a1);
            if (!e || e->kind != FD_KIND_HANDLE) return -EBADF;
            h = e->h;
            LARGE_INTEGER pos; pos.QuadPart = (LONGLONG)(s64)a2;
            if (!SetFilePointerEx(h, pos, NULL, FILE_BEGIN)) return -errno_from_win32(GetLastError());
            if (!SetEndOfFile(h)) return -errno_from_win32(GetLastError());
            return 0;
        }
        const char *path = (const char *)(uintptr_t)a1;
        h = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) return -errno_from_win32(GetLastError());
        LARGE_INTEGER pos; pos.QuadPart = (LONGLONG)(s64)a2;
        BOOL ok = SetFilePointerEx(h, pos, NULL, FILE_BEGIN) && SetEndOfFile(h);
        DWORD err = ok ? 0 : GetLastError();
        CloseHandle(h);
        return ok ? 0 : -errno_from_win32(err);
    }
    case SYS_fsync:
    case SYS_fdatasync:
        return 0;
    case SYS_flock:
        return 0;
    case SYS_umask:
        return 022;

    case SYS_mkdir: {
        const char *path = (const char *)(uintptr_t)a1;
        if (!path) return -EFAULT;
        if (CreateDirectoryA(path, NULL)) return 0;
        return -errno_from_win32(GetLastError());
    }
    case SYS_rmdir:
        if (a1 && RemoveDirectoryA((const char *)(uintptr_t)a1)) return 0;
        return -errno_from_win32(GetLastError());
    case SYS_rename: {
        const char *a = (const char *)(uintptr_t)a1;
        const char *b = (const char *)(uintptr_t)a2;
        if (!a || !b) return -EFAULT;
        if (MoveFileExA(a, b, MOVEFILE_REPLACE_EXISTING)) return 0;
        return -errno_from_win32(GetLastError());
    }
    case SYS_chmod:
    case SYS_fchmod:
    case SYS_chown:
    case SYS_fchown:
    case SYS_fchmodat:
    case SYS_fchownat:
        return 0;
    case SYS_mkdirat: {
        const char *path = (const char *)(uintptr_t)a2;
        if (!path) return -EFAULT;
        if (CreateDirectoryA(path, NULL)) return 0;
        return -errno_from_win32(GetLastError());
    }
    case SYS_renameat: {
        const char *a = (const char *)(uintptr_t)a2;
        const char *b = (const char *)(uintptr_t)a4;
        if (!a || !b) return -EFAULT;
        if (MoveFileExA(a, b, MOVEFILE_REPLACE_EXISTING)) return 0;
        return -errno_from_win32(GetLastError());
    }
    case SYS_getdents:
    case SYS_getdents64:
        return -ENOSYS;
    case SYS_statx:
        return -ENOSYS;

    case SYS_getrandom: {
        if (!a1) return -EFAULT;
        if (a2 == 0) return 0;
        random_bytes((void *)(uintptr_t)a1, (size_t)a2);
        return (s64)a2;
    }

    case SYS_exit:
    case SYS_exit_group:
        ExitProcess((UINT)a1);
        return 0;

    default:
        return -ENOSYS;
    }
}

/* ------------------------------------------------------------------ */
/* Vectored Exception Handler                                          */
/* ------------------------------------------------------------------ */

static int is_patched_site(u64 rip)
{
    for (u32 i = 0; i < g.patch_count; ++i) {
        if (g.patch_addrs[i] == rip) return 1;
    }
    return 0;
}

static LONG CALLBACK LinuxSyscallVehHandler(PEXCEPTION_POINTERS ep)
{
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ILLEGAL_INSTRUCTION && code != EXCEPTION_PRIV_INSTRUCTION)
        return EXCEPTION_CONTINUE_SEARCH;
    PCONTEXT ctx = ep->ContextRecord;
    u64 rip = ctx->Rip;
    if (!is_patched_site(rip)) return EXCEPTION_CONTINUE_SEARCH;
    const u8 *p = (const u8 *)(uintptr_t)rip;
    if (!(p[0] == 0x0f && p[1] == 0x0b)) return EXCEPTION_CONTINUE_SEARCH;
    u64 next_rip = rip + 2;
    s64 result = emulate_syscall(ctx);
    ctx->Rax = (u64)result;
    ctx->Rcx = next_rip;
    ctx->R11 = ctx->EFlags;
    ctx->Rip = next_rip;
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* ------------------------------------------------------------------ */
/* Initial Linux x86-64 stack (argc/argv/envp/auxv) and entry          */
/* ------------------------------------------------------------------ */


static void parse_cmdline(const char *line, char *out, size_t out_cap)
{
    size_t r = 0, w = 0;
    g.argc = 0;
    while (line[r]) {
        while (line[r] == ' ' || line[r] == '\t') r++;
        if (!line[r]) break;
        if (g.argc >= (int)(sizeof(g.argv) / sizeof(g.argv[0]))) break;
        size_t start_w = w;
        int in_quotes = 0;
        for (;;) {
            int bs = 0;
            while (line[r] == '\\') { bs++; r++; }
            if (line[r] == '"') {
                for (int i = 0; i < bs / 2; ++i) { if (w + 1 < out_cap) out[w++] = '\\'; }
                if (bs & 1) {
                    if (w + 1 < out_cap) out[w++] = '"';
                    r++;
                } else {
                    in_quotes = !in_quotes;
                    r++;
                }
                continue;
            }
            for (int i = 0; i < bs; ++i) { if (w + 1 < out_cap) out[w++] = '\\'; }
            if (!line[r]) break;
            if (!in_quotes && (line[r] == ' ' || line[r] == '\t')) break;
            char c = line[r++];
            if (w + 1 < out_cap) out[w++] = c;
        }
        if (w >= out_cap) break;
        out[w++] = '\0';
        g.argv[g.argc++] = out + start_w;
    }
}

static void load_argv_env(void)
{
    const char *cmd = GetCommandLineA();
    if (!cmd) cmd = "app.exe";
    size_t clen = strlen(cmd);
    size_t cap = clen + 4096;
    char *copy = (char *)VirtualAlloc(NULL, cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char *cmd_out = (char *)VirtualAlloc(NULL, cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!copy || !cmd_out) fatal_error("sin memoria para argv");
    memcpy(copy, cmd, clen + 1);
    parse_cmdline(copy, cmd_out, cap);
    if (g.argc == 0) g.argv[g.argc++] = (char *)"app.exe";

    g.envc = 0;
    LPCH env = GetEnvironmentStringsA();
    if (env) {
        const char *p = env;
        while (*p) {
            const char *entry = p;
            size_t n = strlen(p);
            p += n + 1;
            if (entry[0] == '=') continue; /* variables ocultas de unidad */
            if (g.envc < (int)(sizeof(g.envp) / sizeof(g.envp[0])))
                g.envp[g.envc++] = (char *)entry;
        }
    }
}

static u64 stack_push(u64 *top, const void *src, u64 len)
{
    *top -= len;
    memcpy((void *)(uintptr_t)*top, src, (size_t)len);
    return *top;
}

static u64 build_guest_stack(void)
{
    const u64 stack_size = 8ULL * 1024 * 1024;
    u8 *mem = (u8 *)VirtualAlloc(NULL, stack_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) fatal_error("no se pudo reservar la pila del ELF");
    g.stack_lo = (u64)(uintptr_t)mem;
    g.stack_hi = g.stack_lo + stack_size;
    u64 top = g.stack_hi;
    top &= ~15ULL;

    for (int i = 0; i < g.envc; ++i)
        g.guest_env[i] = stack_push(&top, g.envp[i], (u64)strlen(g.envp[i]) + 1);
    for (int i = 0; i < g.argc; ++i)
        g.guest_argv[i] = stack_push(&top, g.argv[i], (u64)strlen(g.argv[i]) + 1);
    static const char platform[] = "x86_64";
    u64 platform_va = stack_push(&top, platform, sizeof(platform));
    u8 rnd[16];
    random_bytes(rnd, sizeof(rnd));
    u64 rand_va = stack_push(&top, rnd, sizeof(rnd));

    typedef struct { u64 k, v; } Aux;
    Aux aux[24];
    int na = 0;
#define ADD_AUX(kk, vv) do { aux[na].k = (u64)(kk); aux[na].v = (u64)(vv); na++; } while (0)
    ADD_AUX(3, g.at_phdr);          /* AT_PHDR */
    ADD_AUX(4, g.phentsize);        /* AT_PHENT */
    ADD_AUX(5, g.phnum);            /* AT_PHNUM */
    ADD_AUX(6, 4096);               /* AT_PAGESZ */
    ADD_AUX(7, 0);                  /* AT_BASE */
    ADD_AUX(8, 0);                  /* AT_FLAGS */
    ADD_AUX(9, g.entry);            /* AT_ENTRY */
    ADD_AUX(11, 0);                 /* AT_UID */
    ADD_AUX(12, 0);                 /* AT_EUID */
    ADD_AUX(13, 0);                 /* AT_GID */
    ADD_AUX(14, 0);                 /* AT_EGID */
    ADD_AUX(23, 0);                 /* AT_SECURE */
    ADD_AUX(17, 100);               /* AT_CLKTCK */
    ADD_AUX(16, 0);                 /* AT_HWCAP */
    ADD_AUX(26, 0);                 /* AT_HWCAP2 */
    ADD_AUX(25, rand_va);           /* AT_RANDOM */
    ADD_AUX(15, platform_va);       /* AT_PLATFORM */
    ADD_AUX(31, g.guest_argv[0]);   /* AT_EXECFN */
    ADD_AUX(0, 0);                  /* AT_NULL */
#undef ADD_AUX

    top &= ~15ULL;
    u64 nwords = (u64)(na * 2) + 1 + (u64)g.envc + 1 + (u64)g.argc + 1;
    if (nwords & 1ULL) top -= 8; /* padding para RSP alineado a 16 */

    for (int i = na - 1; i >= 0; --i) {
        top -= 16;
        *(u64 *)(uintptr_t)top = aux[i].k;
        *(u64 *)(uintptr_t)(top + 8) = aux[i].v;
    }
    top -= 8;
    *(u64 *)(uintptr_t)top = 0;
    for (int i = g.envc - 1; i >= 0; --i) {
        top -= 8;
        *(u64 *)(uintptr_t)top = g.guest_env[i];
    }
    top -= 8;
    *(u64 *)(uintptr_t)top = 0;
    for (int i = g.argc - 1; i >= 0; --i) {
        top -= 8;
        *(u64 *)(uintptr_t)top = g.guest_argv[i];
    }
    top -= 8;
    *(u64 *)(uintptr_t)top = (u64)g.argc;
    if (top & 15ULL) fatal_error("RSP inicial no alineado a 16");
    return top;
}

__attribute__((noreturn)) static void enter_guest(u64 entry, u64 rsp)
{
    __asm__ volatile(
        "mov %0, %%rsp\n\t"
        "xor %%edx, %%edx\n\t"
        "xor %%ecx, %%ecx\n\t"
        "cld\n\t"
        "jmp *%1\n\t"
        :: "r"(rsp), "r"(entry) : "rdx", "rcx", "memory");
    __builtin_unreachable();
}

static void protect_elf_segments(void)
{
    for (int i = 0; i < g.nsegs; ++i) {
        LoadSeg *s = &g.segs[i];
        u64 start = g.load_bias + align_down_u64(s->vaddr, PAGE_SZ);
        u64 end = g.load_bias + align_up_u64(s->vaddr + s->memsz, PAGE_SZ);
        if (end <= start) continue;
        DWORD prot = PAGE_NOACCESS;
        int r = (s->flags & PF_R) != 0;
        int w = (s->flags & PF_W) != 0;
        int x = (s->flags & PF_X) != 0;
        if (x) prot = w ? PAGE_EXECUTE_READWRITE : (r ? PAGE_EXECUTE_READ : PAGE_EXECUTE);
        else if (w) prot = PAGE_READWRITE;
        else if (r) prot = PAGE_READONLY;
        DWORD old = 0;
        if (!VirtualProtect((LPVOID)(uintptr_t)start, (SIZE_T)(end - start), prot, &old))
            fatal_error("VirtualProtect de segmento PT_LOAD fallo");
    }
}

static int detect_wine(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (!nt) return 0;
    if (GetProcAddress(nt, "wine_get_version")) return 1;
    if (GetProcAddress(nt, "wine_get_build_id")) return 1;
    if (GetProcAddress(nt, "wine_get_host_version")) return 1;
    return 0;
}

void mainCRTStartup(void)
{
    gp = (BridgeState *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(BridgeState));
    if (!gp) fatal_error("sin memoria para el estado del puente");
    g.wine = detect_wine();
    int force_veh = 0;
    char vb[16];
    DWORD vl = GetEnvironmentVariableA("RATTLE_A4_FORCE_VEH", vb, sizeof(vb));
    if (vl > 0 && vl < sizeof(vb) && vb[0] != '0' && vb[0] != '\0') force_veh = 1;
    g.veh_mode = force_veh || !g.wine;

    u64 elf_size = 0;
    const u8 *elf = find_rattle_section(&elf_size);
    init_fd_table();
    load_elf(elf, elf_size);
    if (g.veh_mode) patch_elf_syscalls();
    protect_elf_segments();
    FlushInstructionCache(GetCurrentProcess(), (LPCVOID)(uintptr_t)g.map_base,
                          (SIZE_T)g.map_size);
    load_argv_env();
    u64 rsp = build_guest_stack();
    if (g.veh_mode) {
        if (!AddVectoredExceptionHandler(1, LinuxSyscallVehHandler))
            fatal_error("AddVectoredExceptionHandler fallo");
    }
    enter_guest(g.entry, rsp);
}
