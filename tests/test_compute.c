/* test_compute.c - cálculo intensivo escalar + AVX2, sin libc. */
typedef unsigned long usize;
typedef unsigned long long u64;

#include <immintrin.h>

static long sys_write(int fd, const void *buf, usize len) {
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(1), "D"((long)fd), "S"(buf), "d"(len)
                     : "rcx", "r11", "memory");
    return ret;
}
static long sys_exit_group(int code) {
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(231), "D"((long)code)
                     : "rcx", "r11", "memory");
    return ret;
}
static usize cstrlen(const char *s) {
    usize n = 0;
    while (s[n]) n++;
    return n;
}
static void print(const char *s) { sys_write(1, s, cstrlen(s)); }

static u64 scalar_sum(u64 n) {
    u64 acc = 0;
    for (u64 i = 1; i <= n; i++) acc += i * 3u + (i & 7u);
    return acc;
}

__attribute__((target("avx2")))
static u64 avx2_sum(u64 n) {
    /* Suma vectorial de i para i=1..n en bloques de 8 u32; n es múltiplo de 8. */
    __m256i acc = _mm256_setzero_si256();
    __m256i inc = _mm256_set1_epi32(8);
    __m256i v = _mm256_setr_epi32(1, 2, 3, 4, 5, 6, 7, 8);
    u64 blocks = n / 8;
    for (u64 b = 0; b < blocks; b++) {
        acc = _mm256_add_epi32(acc, v);
        v = _mm256_add_epi32(v, inc);
    }
    unsigned int lanes[8];
    _mm256_storeu_si256((__m256i *)lanes, acc);
    u64 total = 0;
    for (int i = 0; i < 8; i++) total += lanes[i];
    return total;
}

int main(void) {
    const u64 n_scalar = 20000000ULL; /* múltiplo de 8 */
    const u64 n_vec = 80000ULL;       /* la suma total cabe en u32 sin desbordar */
    u64 s = scalar_sum(n_scalar);
    u64 v = avx2_sum(n_vec);
    u64 expected_scalar =
        3 * (n_scalar * (n_scalar + 1) / 2) + (n_scalar / 8) * 28ULL;
    u64 expected_vec = n_vec * (n_vec + 1) / 2;
    if (s != expected_scalar) {
        print("COMPUTE_FAIL_SCALAR\n");
        sys_exit_group(51);
    }
    if (v != expected_vec) {
        print("COMPUTE_FAIL_AVX2\n");
        sys_exit_group(52);
    }
    print("COMPUTE_OK\n");
    sys_exit_group(0);
    return 0;
}
