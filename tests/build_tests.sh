#!/bin/sh
# Construye los ELF x86-64 estáticos sin glibc de la batería de pruebas.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/bin}"
mkdir -p "$OUT"

CFLAGS="-nostdlib -static -no-pie -fno-builtin -fno-stack-protector -O2 -Wall -Wextra"

gcc -nostdlib -static -no-pie -o "$OUT/test_syscall.elf" "$HERE/test_syscall.S"
gcc $CFLAGS -o "$OUT/test_argv_env.elf" "$HERE/start.S" "$HERE/test_argv_env.c"
gcc $CFLAGS -o "$OUT/test_file_rw.elf" "$HERE/start.S" "$HERE/test_file_rw.c"
gcc $CFLAGS -o "$OUT/test_mmap_brk.elf" "$HERE/start.S" "$HERE/test_mmap_brk.c"
gcc $CFLAGS -mavx2 -o "$OUT/test_compute.elf" "$HERE/start.S" "$HERE/test_compute.c"

chmod +x "$OUT"/*.elf
echo "Construidos en $OUT:"
file "$OUT"/*.elf
