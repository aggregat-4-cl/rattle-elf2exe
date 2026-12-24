#!/bin/bash
# Suite de validación de rattle-elf2exe v2.0.0 (Aggregat 4 (Chile)):
#  1. Empaqueta los ELF de prueba como PE32+ de 6 secciones (sin .blink).
#  2. Verifica cabeceras, sección .rattle única, VirtualSize exacto e imports.
#  3. Ejecuta los .exe bajo Wine (passthrough Linux syscalls) validando
#     salida, códigos de salida, argv/env, archivos y memoria.
#  4. Repite la suite estática con RATTLE_A4_FORCE_VEH=1 para validar el
#     camino VEH + emulación de syscalls Win32 del puente Aggregat 4.
#  5. Comprueba --gui, --verify, --help/--version, salida por defecto y errores.
#  6. Mide el tiempo de empaquetado y valida rounding_example.elf (static-pie).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
PACKER="${PACKER:-$ROOT/target/release/rattle-elf2exe}"
[ -x "$PACKER" ] || PACKER="$HOME/.local/bin/rattle-elf2exe"
[ -x "$PACKER" ] || { echo "ERROR: no se encontró rattle-elf2exe compilado" >&2; exit 1; }

WINE="${WINE:-/tmp/wine_local/wine}"
if [ ! -x "$WINE" ]; then
    WINE="$(command -v wine || true)"
fi
[ -n "$WINE" ] && [ -x "$WINE" ] || { echo "ERROR: no se encontró Wine (defina WINE=/ruta/a/wine)" >&2; exit 1; }

OBJDUMP="$(command -v x86_64-w64-mingw32-objdump || true)"
FILE="$(command -v file || true)"
PYTHON="$(command -v python3 || true)"
[ -n "$FILE" ] || { echo "ERROR: falta el comando file" >&2; exit 1; }
[ -n "$PYTHON" ] || { echo "ERROR: falta python3 para el parser PE" >&2; exit 1; }

WORK="$(mktemp -d /tmp/rattle_elf2exe_tests.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

"$HERE/build_tests.sh" "$HERE/bin" >/dev/null

run_wine() {
    WINEDEBUG=-all "$WINE" "$@"
}

cd "$WORK"
echo "== 1. Empaquetado PE32+ de 6 secciones =="

check_pe() {
    local exe="$1" elf="$2" subsystem="$3"
    "$PYTHON" - "$exe" "$elf" "$subsystem" <<'PY'
import struct, sys
from pathlib import Path

exe_path, elf_path, subsystem_arg = sys.argv[1:4]
expected_subsystem = int(subsystem_arg)
b = Path(exe_path).read_bytes()
elf = Path(elf_path).read_bytes()

assert len(b) >= 0x40 and b[:2] == b"MZ", "falta firma MZ"
e_lfanew = struct.unpack_from("<I", b, 0x3c)[0]
assert b[e_lfanew:e_lfanew + 4] == b"PE\0\0", "falta firma PE"
coff = e_lfanew + 4
machine, nsec, _ts, _symptr, _nsym, opt_size, _chars = struct.unpack_from("<HHIIIHH", b, coff)
assert machine == 0x8664, f"Machine inesperada: 0x{machine:x}"
opt = coff + 20
magic = struct.unpack_from("<H", b, opt)[0]
assert magic == 0x20B, f"Magic inesperado: 0x{magic:x}"
size_init, size_code = struct.unpack_from("<II", b, opt + 8)
entry = struct.unpack_from("<I", b, opt + 16)[0]
base_code = struct.unpack_from("<I", b, opt + 20)[0]
salign, falign = struct.unpack_from("<II", b, opt + 32)
size_image = struct.unpack_from("<I", b, opt + 56)[0]
size_headers = struct.unpack_from("<I", b, opt + 60)[0]
checksum = struct.unpack_from("<I", b, opt + 64)[0]
subsystem = struct.unpack_from("<H", b, opt + 68)[0]
dll_chars = struct.unpack_from("<H", b, opt + 70)[0]
assert salign == 0x1000, f"SectionAlignment=0x{salign:x}"
assert falign == 0x200, f"FileAlignment=0x{falign:x}"
assert subsystem == expected_subsystem, f"Subsystem={subsystem}, esperado {expected_subsystem}"
assert dll_chars & 0x40, "falta DYNAMIC_BASE en DllCharacteristics"
assert size_image % salign == 0, "SizeOfImage no alineado a SectionAlignment"
assert size_headers % falign == 0 and size_headers <= len(b), "SizeOfHeaders inválido"
assert checksum != 0, "CheckSum no calculado"

sec_table = opt + opt_size
assert sec_table + nsec * 40 <= size_headers, "tabla de secciones fuera de cabeceras"
sections = {}
order = []
max_end = 0
for i in range(nsec):
    o = sec_table + i * 40
    name = b[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
    vsize, va, rsize, rptr = struct.unpack_from("<IIII", b, o + 8)
    chars = struct.unpack_from("<I", b, o + 36)[0]
    assert va % salign == 0, f"{name}: VirtualAddress 0x{va:x} no alineada"
    if rsize:
        assert rptr % falign == 0, f"{name}: PointerToRawData 0x{rptr:x} no alineado"
        assert rptr + rsize <= len(b), f"{name}: datos fuera del archivo"
    assert va + max(vsize, rsize) <= size_image, f"{name}: excede SizeOfImage"
    sections[name] = (vsize, va, rsize, rptr, chars)
    order.append(name)

expected_sections = [".text", ".rdata", ".pdata", ".xdata", ".idata", ".rattle"]
assert order == expected_sections, f"secciones inesperadas: {order} (se esperaban {expected_sections})"
assert ".blink" not in sections, "no debe existir .blink"
rv, rva, rrs, rrp, _ = sections[".rattle"]
iv, iva, irs, irp, _ = sections[".idata"]
assert rv == len(elf), f".rattle VirtualSize={rv} != ELF={len(elf)}"
assert b[rrp:rrp + len(elf)] == elf, "contenido .rattle no coincide con el ELF"
assert rrs == (len(elf) + 0x1ff) & ~0x1ff, ".rattle SizeOfRawData incorrecto"
assert rva == ((iva + iv + 0xfff) & ~0xfff), ".rattle VirtualAddress no consecutiva a .idata"
assert size_image == ((rva + rv + 0xfff) & ~0xfff), "SizeOfImage no ajustado al final"
print(f"  PE OK: {nsec} secciones ({', '.join(order)}), .rattle={rv} B @0x{rva:x}, total={len(b)} B")
PY
}

check_imports() {
    local exe="$1"
    if [ -n "$OBJDUMP" ]; then
        local dlls
        dlls="$("$OBJDUMP" -p "$exe" | awk '$1 == "DLL" && $2 == "Name:" {print $3}' | sort -u)"
        [ "$dlls" = "KERNEL32.dll" ] || {
            echo "ERROR: importaciones inesperadas en $exe: $dlls" >&2
            exit 1
        }
        if "$OBJDUMP" -p "$exe" | grep -qi 'msvcrt'; then
            echo "ERROR: $exe referencia msvcrt" >&2
            exit 1
        fi
    fi
}

for elf in "$HERE/bin"/*.elf; do
    base="$(basename "$elf" .elf)"
    exe="$WORK/$base.exe"
    "$PACKER" "$elf" "$exe" >/dev/null
    "$FILE" "$exe" | grep -q "PE32+ executable (console) x86-64, for MS Windows"
    check_pe "$exe" "$elf" 3
    check_imports "$exe"
    echo "$base.exe: OK ($(stat -c%s "$exe") B)"
done

run_suite() {
    local mode="$1" prefix="$2"
    local dir="$WORK/run_$mode"
    mkdir -p "$dir"
    cd "$dir"

    if [ "$prefix" = "veh" ]; then
        export RATTLE_A4_FORCE_VEH=1
    else
        unset RATTLE_A4_FORCE_VEH || true
    fi

    set +e
    out="$(run_wine "$WORK/test_syscall.exe" "arg con espacios" 2>&1)"
    code=$?
    set -e
    echo "$out" | grep -q "Hola desde ELF x86-64 syscalls directos"
    echo "$out" | grep -q "argv1=arg con espacios"
    [ "$code" -eq 42 ]
    [ "$(cat rattle_test_output.txt)" = "creado con openat/write/close" ]
    rm -f rattle_test_output.txt
    echo "  [$mode] test_syscall: exit=42, salida y archivo OK"

    out="$(RATTLE_TEST=hola_win run_wine "$WORK/test_argv_env.exe" uno "dos tres")"
    echo "$out" | grep -q "^ARGC=3$"
    echo "$out" | grep -q "^ARG\[1\]=uno$"
    echo "$out" | grep -q "^ARG\[2\]=dos tres$"
    echo "$out" | grep -q "^RATTLE_TEST=hola_win$"
    echo "  [$mode] test_argv_env: argv y entorno OK"

    out="$(run_wine "$WORK/test_file_rw.exe" archivo_prueba.txt)"
    echo "$out" | grep -q "FILE_RW_OK"
    [ ! -e archivo_prueba.txt ]
    echo "  [$mode] test_file_rw: openat/write/read/unlink OK"

    out="$(run_wine "$WORK/test_mmap_brk.exe")"
    echo "$out" | grep -q "MEM_OK"
    echo "  [$mode] test_mmap_brk: brk/mmap/munmap OK"

    out="$(run_wine "$WORK/test_compute.exe")"
    echo "$out" | grep -q "COMPUTE_OK"
    echo "  [$mode] test_compute: cálculo escalar + AVX2 OK"
}

echo
echo "== 2. Ejecución completa bajo Wine (passthrough) =="
run_suite passthrough wine

echo
echo "== 3. Emulación Win32 vía VEH (RATTLE_A4_FORCE_VEH=1) =="
run_suite veh veh
unset RATTLE_A4_FORCE_VEH || true

cd "$WORK"
echo
echo "== 4. Modo GUI, --verify, --help/--version y casos límite =="
gui_exe="$WORK/test_compute_gui.exe"
"$PACKER" --gui "$HERE/bin/test_compute.elf" "$gui_exe" >/dev/null
"$FILE" "$gui_exe" | grep -q "PE32+ executable (GUI) x86-64, for MS Windows"
check_pe "$gui_exe" "$HERE/bin/test_compute.elf" 2
check_imports "$gui_exe"
echo "GUI: $("$FILE" -b "$gui_exe")"

"$PACKER" --verify "$HERE/bin/test_syscall.elf" | grep -q "EM_X86_64"
"$PACKER" --verify "$HERE/bin/test_syscall.elf" | grep -q "Entry point: 0x"
"$PACKER" --verify "$HERE/bin/test_syscall.elf" | grep -q "PT_LOAD"
echo "--verify: arquitectura, entry point y segmentos PT_LOAD OK"

"$PACKER" --version | grep -q "Aggregat 4 (Chile)"
"$PACKER" --help | grep -q "Aggregat 4 (Chile)"
"$PACKER" --help | grep -q -- "--gui"
"$PACKER" --help | grep -q -- "--verify"
echo "--help/--version: créditos Aggregat 4 (Chile) OK"

cp "$HERE/bin/test_argv_env.elf" "$WORK/salida_por_defecto.elf"
(cd "$WORK" && "$PACKER" salida_por_defecto.elf >/dev/null)
[ -f "$WORK/salida_por_defecto.exe" ]
"$FILE" "$WORK/salida_por_defecto.exe" | grep -q "PE32+ executable (console) x86-64"
echo "salida por defecto: <entrada>.exe OK"

printf 'esto no es un ELF\n' > "$WORK/invalido.bin"
if "$PACKER" "$WORK/invalido.bin" "$WORK/invalido.exe" >/dev/null 2>"$WORK/invalido.err"; then
    echo "ERROR: se aceptó una entrada no ELF" >&2
    exit 1
fi
grep -q "ELF" "$WORK/invalido.err"
[ ! -e "$WORK/invalido.exe" ]
echo "entrada inválida rechazada OK"

echo
echo "== 5. Rendimiento y ejemplo real rounding =="
N=20
start_ns="$("$PYTHON" -c 'import time; print(time.perf_counter_ns())')"
for _ in $(seq 1 "$N"); do
    "$PACKER" "$HERE/bin/test_compute.elf" "$WORK/bench.exe" >/dev/null
done
end_ns="$("$PYTHON" -c 'import time; print(time.perf_counter_ns())')"
read -r total_ms avg_ms < <("$PYTHON" - "$start_ns" "$end_ns" "$N" <<'PY'
import sys
start, end, n = map(int, sys.argv[1:4])
total_ms = (end - start) / 1e6
print(f"{total_ms:.3f} {total_ms / n:.3f}")
PY
)
echo "Empaquetado de test_compute.elf: $N ejecuciones, total=${total_ms} ms, promedio=${avg_ms} ms"
"$PYTHON" - "$avg_ms" <<'PY'
import sys
avg = float(sys.argv[1])
if avg >= 20.0:
    raise SystemExit(f"ERROR: promedio {avg:.3f} ms >= 20 ms")
PY

if [ -f /tmp/rounding_example.elf ]; then
    "$PACKER" /tmp/rounding_example.elf "$WORK/rounding_example.exe" >/dev/null
    "$FILE" "$WORK/rounding_example.exe" | grep -q "PE32+ executable (console) x86-64, for MS Windows"
    check_pe "$WORK/rounding_example.exe" /tmp/rounding_example.elf 3
    check_imports "$WORK/rounding_example.exe"
    out="$(cd "$WORK" && run_wine "$WORK/rounding_example.exe")"
    expected="ROUNDING_EXAMPLE_OK exp=2.7182817 ln=0.99999994 sin=0.47942555 cos=0.87758255 tan=0.5463025"
    [ "$out" = "$expected" ] || {
        echo "ERROR: salida inesperada de rounding_example: $out" >&2
        exit 1
    }
    echo "rounding_example.elf: $out"
    echo "rounding_example.exe: $("$FILE" -b "$WORK/rounding_example.exe")"
else
    echo "nota: /tmp/rounding_example.elf no existe; se omite el ejemplo rounding"
fi

echo
echo "== 6. Limpieza de temporales =="
residues="$(find /tmp -maxdepth 1 \( -name 'rattle_pack_*' -o -name 'rattle_app_*' \) -print 2>/dev/null || true)"
if [ -n "$residues" ]; then
    echo "ERROR: residuos en /tmp:" >&2
    echo "$residues" >&2
    exit 1
fi
echo "sin residuos rattle_pack_* / rattle_app_* en /tmp OK"
echo
echo "TODAS LAS PRUEBAS PASARON"
