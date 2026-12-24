# rattle-elf2exe

**Empaquetador nativo de binarios ELF64 x86-64 (Rattle) como ejecutables PE32+ Win64 autocontenidos, con el Aggregat 4 Linux-to-Win32 Syscall Bridge.**

Versión **2.0.0** — © 2026 **Aggregat 4 (Chile)** · Licencia [Apache-2.0](LICENSE)

`rattle-elf2exe` toma un ELF64 x86-64 (`ET_EXEC` o `ET_DYN`) y produce un único `.exe` PE32+ de Windows x86-64 que contiene:

1. Un **puente Win32 propio** (`runtime/a4_linux_bridge.c`) compilado sin CRT y enlazado únicamente contra `KERNEL32.dll` (sin `msvcrt.dll`, sin `libgcc`, sin extracción a `%TEMP%`).
2. El **payload ELF original** en la sección `.rattle`.

El empaquetado se realiza **en memoria y en Rust puro**: no invoca herramientas externas, no usa subprocesos ni deja archivos temporales. El único requisito de compilación es `x86_64-w64-mingw32-gcc` (para compilar el puente una vez mediante `build.rs`).

El proyecto es **100 % propiedad de Aggregat 4 (Chile)** y no incluye ni depende de blink, Cosmopolitan, `vendor/`, `toolchain/` ni de ningún otro componente de terceros.

---

## Arquitectura

```
   app.elf (ELF64 x86-64, ET_EXEC o ET_DYN/PIE)
            │
            ▼
   rattle-elf2exe (Rust, inyección PE32+ pura)
            │  añade la sección .rattle
            ▼
   app.exe (PE32+ Win64, 6 secciones)
   ├─ .text .rdata .pdata .xdata .idata   (Aggregat 4 Linux-to-Win32 Syscall Bridge)
   └─ .rattle                             (ELF original byte a byte)
            │
            ▼  ejecución en memoria (sin archivos temporales)
   bridge:
     ├─ localiza .rattle en el propio PE (GetModuleHandleA(NULL) + cabeceras NT/secciones)
     ├─ valida Elf64_Ehdr y mapea PT_LOAD con VirtualAlloc (RAM)
     ├─ copia p_filesz, zero-fill .bss, aplica relocaciones PIE (RELATIVE/GLOB_DAT/JUMP_SLOT)
     ├─ VirtualProtect según PF_R/PF_W/PF_X
     ├─ construye pila ABI Linux x86-64 (argc/argv/envp/auxv) y salta a e_entry
     └─ ejecuta syscalls Linux x86-64 → Win32
```

### Aggregat 4 Linux-to-Win32 Syscall Bridge (`runtime/a4_linux_bridge.c`)

- **Sin CRT / sin `msvcrt.dll`**: C puro Win32 (`#include <windows.h>`) compilado con:

  ```bash
  x86_64-w64-mingw32-gcc -O3 -s -nostdlib -e mainCRTStartup -mconsole \
    -ffreestanding -fno-builtin -fno-stack-protector \
    -fno-tree-loop-distribute-patterns -Wl,--disable-reloc-section \
    runtime/a4_linux_bridge.c -o bridge_template.exe -lkernel32
  ```

  Implementa su propio `memset`/`memcpy`/`memmove`/`strlen` y asigna su estado en memoria dinámica; no deja temporales en disco.

- **Importaciones**: únicamente `KERNEL32.dll`. `advapi32.dll` solo se resuelve dinámicamente (`LoadLibraryA` + `GetProcAddress("SystemFunction036")`) si se invoca `getrandom`.

- **Cargador ELF64 en memoria**:
  - Localiza `.rattle` en el propio PE32+ vía `GetModuleHandleA(NULL)` + cabeceras DOS/NT/secciones.
  - Valida `\x7fELF`, `ELFCLASS64`, little-endian, `EM_X86_64`, `ET_EXEC`/`ET_DYN` y los `PT_LOAD`.
  - Reserva `min_vaddr..max_vaddr` con `VirtualAlloc`; en `ET_EXEC` intenta la dirección fija, en `ET_DYN` una base relocalizable.
  - Copia `p_filesz`, rellena `.bss` con ceros y aplica `VirtualProtect` según `PF_R/PF_W/PF_X`.
  - Relocaciones PIE: aplica `R_X86_64_RELATIVE`, `R_X86_64_64`, `R_X86_64_GLOB_DAT`, `R_X86_64_JUMP_SLOT` y `DT_RELR`; las `R_X86_64_IRELATIVE` las resuelve glibc en `static-pie`.
  - Construye una pila ABI Linux x86-64: `[argc][argv...][NULL][envp...][NULL][auxv...]`, con `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ=4096`, `AT_ENTRY`, `AT_RANDOM`, `AT_PLATFORM`, `AT_EXECFN` y `AT_NULL`, `RSP` alineado a 16 y salto a `e_entry`.

- **Emulación de syscalls Linux x86-64 → Win32** (registro de syscall en `RAX`, argumentos en `RDI, RSI, RDX, R10, R8, R9`, retorno en `RAX` o `-errno`):
  - **E/S**: `read(0)`, `write(1)`, `open(2)`, `openat(257)`, `close(3)`, `lseek(8)`, `fstat(5)`, `newfstatat(262)`, `unlink(87)`, `unlinkat(263)`, `getcwd(79)`, `chdir(80)`, `access(21)`, `faccessat(269)`, `creat(85)`, `readlink(89)`, `readlinkat(267)` (`/proc/self/exe`, `/proc/self/cwd`), `dup`, `dup2`, `dup3`, `fcntl`, `pipe`, `pipe2`, `readv`, `writev`, `pread64`, `pwrite64`, `truncate`, `ftruncate`, `fsync`, `fdatasync`, `flock`, `mkdir`, `mkdirat`, `rmdir`, `rename`, `renameat`, `chmod`, `fchmod`, `fchmodat`, `chown`, `fchown`, `fchownat`, `umask`, `poll`, `ppoll`, `ioctl`, y `/proc/self/maps` sintético para arranque de glibc.
  - **Memoria**: `brk(12)`, `mmap(9)` (anónimo), `munmap(11)`, `mprotect(10)`, `mremap(25)`, `msync(26)`, `madvise(28)`.
  - **Sincronización/hilos/tiempo**: `futex(202)` (usando `WaitOnAddress`/`WakeByAddress*` si están disponibles), `sched_yield(24)`, `nanosleep(35)`, `clock_nanosleep(230)`, `clock_gettime(228)`, `clock_getres(229)`, `gettimeofday(96)`, `time(201)`, `arch_prctl(158)` (`ARCH_SET_FS`/`ARCH_GET_FS` con `wrfsbase`/`rdfsbase` REX.W para TLS), `set_tid_address`, `set_robust_list`, `get_robust_list`, `rseq`, `sched_getaffinity`, `sched_setaffinity`, `sigaltstack`, `rt_sigaction`, `rt_sigprocmask`, `tgkill`, `tkill`.
  - **Proceso/sistema**: `getpid(39)`, `gettid(186)`, `getppid(110)`, `getuid`/`getgid`/`geteuid`/`getegid`, `getgroups`, `uname(63)`, `sysinfo(99)`, `times(100)`, `getrlimit(97)`, `prlimit64(302)`, `prctl(157)`, `getrandom(318)` (`RtlGenRandom`/`SystemFunction036` con respaldo PRNG), `exit(60)` y `exit_group(231)` → `ExitProcess((UINT)rdi)`.

- **Interceptación de syscalls**:
  - **Windows nativo (modo VEH)**: un decodificador de longitudes x86-64 recorre los segmentos ejecutables y sustituye únicamente las instrucciones `syscall` reales (`0F 05`) por `ud2` (`0F 0B`), evitando falsos positivos en datos o inmediatos. Se registra `AddVectoredExceptionHandler(1, LinuxSyscallVehHandler)`, que captura `EXCEPTION_ILLEGAL_INSTRUCTION`/`EXCEPTION_PRIV_INSTRUCTION`, emula la syscall, escribe el resultado en `RAX`, clobbers `RCX`/`R11` como el kernel Linux y avanza `RIP += 2`.
  - **Wine**: se detecta `wine_get_version`/`wine_get_build_id`/`wine_get_host_version` en `ntdll.dll`. En ese entorno no se parchean los `syscall`: el ELF los ejecuta directamente contra el kernel Linux anfitrión (passthrough), lo que preserva la base `FS` que necesita el runtime de Wine/glibc. `RATTLE_A4_FORCE_VEH=1` fuerza el camino VEH para validar la emulación Win32 en Wine con binarios que no usan TLS.

### Inyector PE32+ (`src/main.rs`)

- Valida el ELF de entrada: cabecera ELF64 little-endian, `EM_X86_64`, tabla de program headers dentro del archivo y cada segmento `PT_LOAD` dentro de límites.
- Reutiliza la plantilla del puente compilada por `build.rs` e incrustada con `include_bytes!`.
- Añade solo la sección `.rattle` respetando estrictamente:
  - `FileAlignment = 0x200`, `SectionAlignment = 0x1000`.
  - `VirtualSize` **exacto** igual al tamaño real del ELF (sin redondear).
  - `SizeOfRawData` redondeado a `0x200` y `PointerToRawData` alineado a `0x200`.
  - `VirtualAddress` consecutiva alineada a `0x1000`; `SizeOfImage` ajustado al final y múltiplo de `0x1000`.
  - `NumberOfSections` actualizado, `SizeOfInitializedData` actualizado, `Subsystem = 3` (consola) o `2` con `--gui`, `CheckSum` PE estándar recalculado, `IMAGE_FILE_DEBUG_STRIPPED`/`IMAGE_FILE_RELOCS_STRIPPED` limpiados y `DYNAMIC_BASE`/`HIGH_ENTROPY_VA` activados.
  - Tabla de secciones y cabeceras validadas internamente antes de devolver la imagen.
- El layout resultante es de **6 secciones**: `.text`, `.rdata`, `.pdata`, `.xdata`, `.idata` y `.rattle` (sin `.blink`).
- Reserva la capacidad final una sola vez y calcula el checksum en un bucle sin ramas.

### Interfaz de línea de comandos

```
rattle-elf2exe [OPTIONS] <ENTRADA> [SALIDA]

Arguments:
  <ENTRADA>  Ruta al binario ELF64 x86-64 de entrada
  [SALIDA]   Ruta del ejecutable PE32+ de salida (por defecto: <ENTRADA>.exe)

Options:
      --gui     Genera un ejecutable Windows GUI (Subsystem 2, sin ventana de consola)
      --verify  Valida el ELF y muestra arquitectura, entry point y segmentos PT_LOAD
  -h, --help    Ayuda
  -V, --version Versión y créditos (Aggregat 4 (Chile))
```

Ejemplos:

```bash
rattle-elf2exe app.elf
rattle-elf2exe app.elf salida/app.exe
rattle-elf2exe --gui app.elf app-gui.exe
rattle-elf2exe --verify app.elf
```

---

## Compilación

Requisitos:

- Rust estable (`rustc`/`cargo`) con acceso a crates.io para `clap` (solo en tiempo de compilación).
- `x86_64-w64-mingw32-gcc` (mingw-w64) y binutils mingw (`x86_64-w64-mingw32-objdump` para inspección/pruebas).
- `python3` y `file` para la suite de pruebas.
- Wine (opcional) para ejecutar y validar los `.exe` generados en Linux.

```bash
cargo build --release
# binario: target/release/rattle-elf2exe
```

`build.rs` compila `runtime/a4_linux_bridge.c` en `$OUT_DIR/bridge_template.exe` y `src/main.rs` incrusta esa plantilla con `include_bytes!`.

Instalación local:

```bash
install -Dm755 target/release/rattle-elf2exe ~/.local/bin/rattle-elf2exe
```

---

## Pruebas y validación

```bash
cargo test --release -- --nocapture
bash tests/run_tests.sh
```

La suite `tests/run_tests.sh`:

1. Recompila los ELF de prueba sin glibc (`tests/build_tests.sh`).
2. Empaqueta toda la suite en modo consola y verifica con `file`, `x86_64-w64-mingw32-objdump -p` y un parser PE en Python:
   - `PE32+ executable (console) x86-64, for MS Windows`.
   - Exactamente **6 secciones**: `.text`, `.rdata`, `.pdata`, `.xdata`, `.idata`, `.rattle` (sin `.blink`).
   - `SectionAlignment=0x1000`, `FileAlignment=0x200`, `SizeOfImage` alineado.
   - `.rattle` presente con `VirtualSize` exacto, `SizeOfRawData` redondeado, `VirtualAddress`/`PointerToRawData` alineados y contenido idéntico byte a byte al ELF de entrada.
   - Importaciones únicas: `KERNEL32.dll` (sin `msvcrt`).
3. Ejecuta cada `.exe` bajo Wine y valida salida, código de salida, argumentos con espacios, entorno, archivos y memoria: `test_syscall` (exit 42), `test_argv_env`, `test_file_rw`, `test_mmap_brk`, `test_compute` (escalar + AVX2).
4. Repite la suite estática bajo `RATTLE_A4_FORCE_VEH=1` para validar el camino VEH + emulación Win32 completa (E/S, mmap/brk, etc.).
5. Comprueba `--gui` (Subsystem 2, `file` GUI), `--verify`, `--help`/`--version` con créditos de Aggregat 4 (Chile), salida por defecto `<entrada>.exe`, rechazo de entradas no ELF y el ejemplo real `rounding_example.elf` (`static-pie` con glibc, TLS y auxv) si está disponible en `/tmp/rounding_example.elf`.
6. Mide el tiempo de empaquetado (20 ejecuciones, promedio < 20 ms) y comprueba que no queden residuos `rattle_pack_*`/`rattle_app_*` en `/tmp`.

### Nota sobre Wine y Windows nativo

- En **Wine**, el camino por defecto (passthrough) ejecuta los `syscall` del ELF directamente contra el kernel Linux anfitrión; esto permite probar íntegramente los payloads, incluido `rounding_example.elf` con glibc `static-pie` y TLS.
- El camino **VEH** (el que usará un Windows nativo) se valida en Wine con `RATTLE_A4_FORCE_VEH=1` sobre todos los payloads sin TLS; no se fuerza en `rounding` porque el despacho de excepciones de Wine usa la base `FS` de Linux y ésta se cambia al TLS del huésped.

---

## Estructura del repositorio

```
build.rs                 Compila runtime/a4_linux_bridge.c -> $OUT_DIR/bridge_template.exe
Cargo.toml / Cargo.lock  Metadatos y dependencias (clap derive)
src/main.rs              CLI, validador ELF64 y empaquetador PE32+
runtime/a4_linux_bridge.c  Cargador ELF64 + puente de syscalls Linux→Win32 + VEH (Aggregat 4)
tests/                   ELF de prueba sin glibc + build_tests.sh + run_tests.sh
CITATION.cff             Metadatos de cita (Aggregat 4 (Chile))
LICENSE                  Apache License 2.0
NOTICE                   Aviso de propiedad intelectual (Aggregat 4 (Chile))
.gitignore               Excluye /target, *.elf, *.exe, *.dbg, *.tmp
```

---

## Licencia y propiedad intelectual

- Todo el código de `rattle-elf2exe` (empaquetador Rust, Aggregat 4 Linux-to-Win32 Syscall Bridge, `build.rs`, pruebas y documentación) es © 2026 **Aggregat 4 (Chile)** y se distribuye bajo **Apache License 2.0** (véase `LICENSE`).
- Este proyecto no incluye ni depende de código o binarios de terceros. Las únicas dependencias en tiempo de ejecución del `.exe` generado son las API del sistema Windows (`KERNEL32.dll` y, de forma dinámica y opcional, `advapi32.dll` para `RtlGenRandom`).
- El software se proporciona «tal cual», sin garantías de ningún tipo.

## Cita

Si utilizas este software, cita:

```bibtex
@software{aggregat4_rattle_elf2exe_2026,
  author  = {Aggregat 4 (Chile)},
  title   = {rattle-elf2exe: ELF64 x86-64 to self-contained Win64 PE32+ packager with the Aggregat 4 Linux-to-Win32 Syscall Bridge},
  version = {2.0.0},
  year    = {2026},
  url     = {https://github.com/aggregat-4-cl/rattle-elf2exe}
}
```

Los metadatos completos están en `CITATION.cff`.
