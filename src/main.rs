//! `rattle-elf2exe`: empaqueta un binario ELF64 x86-64 (Rattle) en un único
//! `.exe` PE32+ Windows autocontenido.
//!
//! El empaquetador es 100 % Rust puro en tiempo de ejecución: incrusta la
//! plantilla del Aggregat 4 Linux-to-Win32 Syscall Bridge (compilada por
//! `build.rs` con mingw-w64, sin CRT ni `msvcrt.dll`) y añade la sección
//! `.rattle` directamente sobre la cabecera PE32+, sin invocar herramientas
//! externas ni crear archivos temporales. El ELF se carga y ejecuta 100 %
//! en memoria.
//!
//! Copyright 2026 Aggregat 4 (Chile)
//! SPDX-License-Identifier: Apache-2.0

use clap::Parser;
use std::fs;
use std::path::{Path, PathBuf};

const STUB_TEMPLATE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/bridge_template.exe"));

const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x20b;
const IMAGE_SUBSYSTEM_WINDOWS_GUI: u16 = 2;
const IMAGE_SUBSYSTEM_WINDOWS_CUI: u16 = 3;
const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_FILE_DEBUG_STRIPPED: u16 = 0x0200;
const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;
const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA: u16 = 0x0020;

const FILE_ALIGNMENT: u32 = 0x200;
const SECTION_ALIGNMENT: u32 = 0x1000;

const ELFCLASS64: u8 = 2;
const EM_X86_64: u16 = 0x3e;

#[derive(Parser, Debug)]
#[command(
    name = "rattle-elf2exe",
    version = "2.0.0 — Aggregat 4 (Chile)",
    about = "Empaqueta un ELF64 x86-64 de Rattle en un PE32+ Win64 autocontenido",
    long_about = "rattle-elf2exe v2.0.0 — Aggregat 4 (Chile)\n\n\
        Convierte un binario ELF64 x86-64 en un único ejecutable PE32+ de Windows \
        (x86-64) autocontenido: incrusta el ELF en la sección .rattle y lo ejecuta \
        en memoria mediante el Aggregat 4 Linux-to-Win32 Syscall Bridge, un cargador \
        ELF64 y puente de syscalls Win32 propio, sin CRT ni dependencias de terceros. \
        El empaquetado se realiza en memoria y en pocos milisegundos, sin subprocesos \
        ni archivos temporales.",
    after_help = "© 2026 Aggregat 4 (Chile) — https://github.com/aggregat-4-cl/rattle-elf2exe\n\
        Licencia Apache-2.0",
    disable_help_subcommand = true
)]
struct Cli {
    /// Ruta al binario ELF64 x86-64 de entrada
    #[arg(value_name = "ENTRADA")]
    input: PathBuf,

    /// Ruta del ejecutable PE32+ de salida (por defecto: <ENTRADA>.exe)
    #[arg(value_name = "SALIDA", conflicts_with = "verify")]
    output: Option<PathBuf>,

    /// Genera un ejecutable Windows GUI (Subsystem 2, sin ventana de consola)
    #[arg(long, conflicts_with = "verify")]
    gui: bool,

    /// Valida el ELF y muestra arquitectura, entry point y segmentos PT_LOAD sin generar salida
    #[arg(long, conflicts_with_all = ["output", "gui"])]
    verify: bool,
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("rattle-elf2exe: error: {err}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let payload = fs::read(&cli.input).map_err(|e| {
        format!(
            "no se pudo leer el ELF de entrada {}: {e}",
            cli.input.display()
        )
    })?;
    let elf = parse_elf_x86_64(&payload)
        .map_err(|e| format!("{} no es un ELF64 x86-64 válido: {e}", cli.input.display()))?;

    if cli.verify {
        print_verify(&cli.input, &elf);
        return Ok(());
    }

    let output = cli
        .output
        .unwrap_or_else(|| default_output_path(&cli.input));
    let output_abs = if output.is_absolute() {
        output
    } else {
        std::env::current_dir()
            .map_err(|e| format!("no se pudo obtener el directorio actual: {e}"))?
            .join(&output)
    };
    if let Some(parent) = output_abs.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "no se pudo crear el directorio de salida {}: {e}",
                    parent.display()
                )
            })?;
        }
    }

    let pe = build_pe_image(&payload, cli.gui)?;
    fs::write(&output_abs, &pe)
        .map_err(|e| format!("no se pudo escribir {}: {e}", output_abs.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&output_abs, fs::Permissions::from_mode(0o755));
    }

    let subsystem = if cli.gui { "GUI" } else { "console" };
    println!(
        "rattle-elf2exe: generado {} ({} bytes, PE32+ {}, ELF {} bytes)",
        output_abs.display(),
        pe.len(),
        subsystem,
        payload.len()
    );
    Ok(())
}

fn default_output_path(input: &Path) -> PathBuf {
    let mut out = input.to_path_buf();
    out.set_extension("exe");
    out
}

fn print_verify(path: &Path, elf: &ElfInfo) {
    println!("Archivo: {}", path.display());
    println!("Formato: ELF64 little-endian");
    println!(
        "Tipo: {} ({})",
        match elf.e_type {
            1 => "ET_REL",
            2 => "ET_EXEC",
            3 => "ET_DYN",
            4 => "ET_CORE",
            _ => "ET_UNKNOWN",
        },
        elf.e_type
    );
    println!("Arquitectura: x86-64 (EM_X86_64 = 0x{:04x})", elf.machine);
    println!("Entry point: 0x{:016x}", elf.entry);
    println!("Segmentos PT_LOAD: {}", elf.load_segments.len());
    for seg in &elf.load_segments {
        println!(
            "  [{}] vaddr=0x{:016x} paddr=0x{:016x} filesz=0x{:x} ({} bytes) memsz=0x{:x} flags={} align=0x{:x}",
            seg.index,
            seg.vaddr,
            seg.paddr,
            seg.filesz,
            seg.filesz,
            seg.memsz,
            format_flags(seg.flags),
            seg.align
        );
    }
}

fn format_flags(flags: u32) -> String {
    let r = if flags & 4 != 0 { 'R' } else { '-' };
    let w = if flags & 2 != 0 { 'W' } else { '-' };
    let x = if flags & 1 != 0 { 'X' } else { '-' };
    format!("{r}{w}{x}")
}

// ---------------------------------------------------------------------------
// ELF64 x86-64 parser / validator
// ---------------------------------------------------------------------------

struct ElfSegment {
    index: usize,
    vaddr: u64,
    paddr: u64,
    filesz: u64,
    memsz: u64,
    flags: u32,
    align: u64,
}

struct ElfInfo {
    e_type: u16,
    machine: u16,
    entry: u64,
    load_segments: Vec<ElfSegment>,
}

fn parse_elf_x86_64(bytes: &[u8]) -> Result<ElfInfo, String> {
    if bytes.len() < 64 {
        return Err(format!(
            "archivo demasiado pequeño ({} bytes; una cabecera ELF64 requiere al menos 64)",
            bytes.len()
        ));
    }
    if &bytes[0..4] != b"\x7fELF" {
        return Err("la cabecera no comienza con los bytes mágicos ELF (\\x7fELF)".to_string());
    }
    if bytes[4] != ELFCLASS64 {
        return Err(format!(
            "clase ELF incorrecta: {} (se esperaba ELFCLASS64 = 2)",
            bytes[4]
        ));
    }
    if bytes[5] != 1 {
        return Err(format!(
            "endianness ELF no soportada: {} (se esperaba little-endian = 1)",
            bytes[5]
        ));
    }
    if bytes[6] != 1 {
        return Err(format!(
            "versión ELF no soportada: {} (se esperaba EV_CURRENT = 1)",
            bytes[6]
        ));
    }
    let machine = u16_at(bytes, 18)?;
    if machine != EM_X86_64 {
        return Err(format!(
            "arquitectura ELF incorrecta: 0x{machine:04x} (se esperaba EM_X86_64 = 0x003e)"
        ));
    }
    let e_type = u16_at(bytes, 16)?;
    let entry = u64_at(bytes, 24)?;
    let phoff = u64_at(bytes, 32)?;
    let phentsize = u16_at(bytes, 54)?;
    let phnum = u16_at(bytes, 56)?;

    let mut load_segments = Vec::new();
    if phnum > 0 {
        if phentsize < 56 {
            return Err(format!(
                "e_phentsize inválido: {phentsize} (mínimo 56 para ELF64)"
            ));
        }
        let table_len = (phentsize as u64)
            .checked_mul(phnum as u64)
            .ok_or_else(|| "desbordamiento en la tabla de program headers".to_string())?;
        let table_end = phoff
            .checked_add(table_len)
            .ok_or_else(|| "desbordamiento en la posición de la tabla de program headers".to_string())?;
        if table_end > bytes.len() as u64 {
            return Err(format!(
                "tabla de program headers fuera del archivo (fin 0x{table_end:x} > tamaño 0x{:x})",
                bytes.len()
            ));
        }
        for i in 0..phnum as usize {
            let off = (phoff as usize).checked_add(i * phentsize as usize).ok_or_else(|| {
                "desbordamiento al recorrer program headers".to_string()
            })?;
            let p_type = u32_at(bytes, off)?;
            if p_type != 1 {
                continue; // PT_LOAD == 1
            }
            let flags = u32_at(bytes, off + 4)?;
            let p_offset = u64_at(bytes, off + 8)?;
            let vaddr = u64_at(bytes, off + 16)?;
            let paddr = u64_at(bytes, off + 24)?;
            let filesz = u64_at(bytes, off + 32)?;
            let memsz = u64_at(bytes, off + 40)?;
            let align = u64_at(bytes, off + 48)?;
            let end = p_offset
                .checked_add(filesz)
                .ok_or_else(|| format!("PT_LOAD[{i}] desborda el espacio de direcciones"))?;
            if end > bytes.len() as u64 {
                return Err(format!(
                    "PT_LOAD[{i}] fuera del archivo (offset 0x{p_offset:x} + filesz 0x{filesz:x} > 0x{:x})",
                    bytes.len()
                ));
            }
            load_segments.push(ElfSegment {
                index: i,
                vaddr,
                paddr,
                filesz,
                memsz,
                flags,
                align,
            });
        }
    }

    Ok(ElfInfo {
        e_type,
        machine,
        entry,
        load_segments,
    })
}

// ---------------------------------------------------------------------------
// Pure PE32+ section injector
// ---------------------------------------------------------------------------

struct ExistingSection {
    raw_size: u32,
    raw_ptr: u32,
}

struct NewSection<'a> {
    name: &'static [u8],
    data: &'a [u8],
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
    characteristics: u32,
}

fn build_pe_image<'a>(payload: &'a [u8], gui: bool) -> Result<Vec<u8>, String> {
    let stub = STUB_TEMPLATE;
    if stub.len() < 0x40 || &stub[0..2] != b"MZ" {
        return Err("la plantilla del puente no es un ejecutable PE válido (falta MZ)".to_string());
    }
    let e_lfanew = u32_at(stub, 0x3c)? as usize;
    if e_lfanew
        .checked_add(4 + 20)
        .map_or(true, |end| end > stub.len())
    {
        return Err("e_lfanew de la plantilla apunta fuera del archivo".to_string());
    }
    if &stub[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err("la plantilla no contiene la firma PE\\0\\0".to_string());
    }

    let coff = e_lfanew + 4;
    let machine = u16_at(stub, coff)?;
    if machine != IMAGE_FILE_MACHINE_AMD64 {
        return Err(format!(
            "la plantilla no es x86-64 (Machine = 0x{machine:04x})"
        ));
    }
    let num_sections = u16_at(stub, coff + 2)? as usize;
    let ptr_symbols = u32_at(stub, coff + 8)?;
    let opt_size = u16_at(stub, coff + 16)? as usize;
    let characteristics = u16_at(stub, coff + 18)?;

    let opt = coff + 20;
    if opt_size < 112 || opt.checked_add(opt_size).map_or(true, |end| end > stub.len()) {
        return Err("SizeOfOptionalHeader inválido en la plantilla".to_string());
    }
    let magic = u16_at(stub, opt)?;
    if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC {
        return Err(format!(
            "la plantilla no es PE32+ (Magic = 0x{magic:04x})"
        ));
    }
    let section_alignment = u32_at(stub, opt + 32)?;
    let file_alignment = u32_at(stub, opt + 36)?;
    if section_alignment != SECTION_ALIGNMENT || file_alignment != FILE_ALIGNMENT {
        return Err(format!(
            "alineaciones inesperadas en la plantilla: SectionAlignment=0x{section_alignment:x}, FileAlignment=0x{file_alignment:x} (se esperaban 0x{SECTION_ALIGNMENT:x}/0x{FILE_ALIGNMENT:x})"
        ));
    }
    let size_of_image = u32_at(stub, opt + 56)?;
    let size_of_headers = u32_at(stub, opt + 60)? as usize;
    let subsystem = u16_at(stub, opt + 68)?;

    let section_table = opt
        .checked_add(opt_size)
        .ok_or_else(|| "desbordamiento en la tabla de secciones".to_string())?;
    let old_table_end = section_table
        .checked_add(num_sections.checked_mul(40).ok_or_else(|| "demasiadas secciones".to_string())?)
        .ok_or_else(|| "desbordamiento en la tabla de secciones".to_string())?;
    if old_table_end > stub.len() || old_table_end > size_of_headers {
        return Err("la tabla de secciones de la plantilla está corrupta".to_string());
    }

    let mut existing = Vec::with_capacity(num_sections);
    let mut max_va_end: u64 = 0;
    let mut min_raw_ptr = usize::MAX;
    let mut max_raw_end: u64 = 0;
    for i in 0..num_sections {
        let o = section_table + i * 40;
        let virtual_size = u32_at(stub, o + 8)?;
        let virtual_address = u32_at(stub, o + 12)?;
        let raw_size = u32_at(stub, o + 16)?;
        let raw_ptr = u32_at(stub, o + 20)?;
        let sec_chars = u32_at(stub, o + 36)?;
        if raw_size > 0 {
            let raw_end = (raw_ptr as u64)
                .checked_add(raw_size as u64)
                .ok_or_else(|| "desbordamiento en sección existente".to_string())?;
            if raw_end > stub.len() as u64 {
                return Err(format!(
                    "la sección {i} de la plantilla excede el archivo"
                ));
            }
            min_raw_ptr = min_raw_ptr.min(raw_ptr as usize);
            max_raw_end = max_raw_end.max(raw_end);
        }
        let extent = virtual_address as u64 + virtual_size.max(raw_size) as u64;
        max_va_end = max_va_end.max(extent);
        let _ = size_of_image;
        let _ = sec_chars;
        existing.push(ExistingSection { raw_size, raw_ptr });
    }
    if min_raw_ptr == usize::MAX {
        min_raw_ptr = size_of_headers;
    }

    // Work on a mutable copy; expand the header area only if the two new
    // section headers would not fit before the first raw section.
    let mut img = stub.to_vec();
    let new_section_count = num_sections
        .checked_add(1)
        .ok_or_else(|| "demasiadas secciones".to_string())?;
    if new_section_count > u16::MAX as usize {
        return Err("NumberOfSections excede el límite PE".to_string());
    }
    let new_table_end = section_table
        .checked_add(new_section_count * 40)
        .ok_or_else(|| "desbordamiento en la tabla de secciones".to_string())?;
    let mut header_size = size_of_headers;
    if new_table_end > header_size || new_table_end > min_raw_ptr {
        let required = new_table_end.max(min_raw_ptr);
        let aligned = align_up_u64(required as u64, FILE_ALIGNMENT as u64)?;
        if aligned > u32::MAX as u64 {
            return Err("SizeOfHeaders excede el límite PE".to_string());
        }
        let new_header_size = aligned as usize;
        let delta = new_header_size
            .checked_sub(header_size)
            .ok_or_else(|| "tamaño de cabeceras inválido".to_string())?;
        if delta == 0 {
            return Err("no hay espacio para las nuevas cabeceras PE".to_string());
        }
        let old_header_size = header_size;
        let mut expanded = Vec::with_capacity(img.len() + delta);
        expanded.extend_from_slice(&img[..old_header_size]);
        expanded.resize(old_header_size + delta, 0);
        expanded.extend_from_slice(&img[old_header_size..]);
        img = expanded;
        header_size = new_header_size;
        for sec in existing.iter_mut() {
            if sec.raw_size > 0 {
                sec.raw_ptr = sec
                    .raw_ptr
                    .checked_add(delta as u32)
                    .ok_or_else(|| "desbordamiento al reubicar sección".to_string())?;
            }
        }
        max_raw_end += delta as u64;
        // Patch moved raw pointers back into the copied section table.
        for (i, sec) in existing.iter().enumerate() {
            let o = section_table + i * 40;
            write_u32(&mut img, o + 20, sec.raw_ptr)?;
        }
        let sym_ptr_fixed = if ptr_symbols != 0 {
            ptr_symbols
                .checked_add(u32::try_from(delta).map_err(|_| "delta demasiado grande".to_string())?)
                .ok_or_else(|| "desbordamiento en PointerToSymbolTable".to_string())?
        } else {
            0
        };
        write_u32(&mut img, coff + 8, sym_ptr_fixed)?;
    }

    // Virtual address for the next section: aligned after all existing ones.
    let mut next_va = align_up_u64(max_va_end, SECTION_ALIGNMENT as u64)?;
    if next_va == 0 {
        next_va = SECTION_ALIGNMENT as u64;
    }
    let mut next_raw = align_up_u64(
        (img.len() as u64).max(max_raw_end),
        FILE_ALIGNMENT as u64,
    )?;

    let payload_size = u32::try_from(payload.len())
        .map_err(|_| "el ELF incrustado excede el límite de 4 GiB".to_string())?;
    if payload_size == 0 {
        return Err("el payload ELF está vacío".to_string());
    }

    let data_chars = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    let mut new_sections: Vec<NewSection<'a>> = Vec::with_capacity(1);

    for (name, data, size) in [
        (&b".rattle"[..], payload, payload_size),
    ] {
        if next_va > u32::MAX as u64 || next_raw > u32::MAX as u64 {
            return Err("la imagen PE32+ excede el espacio direccionable de 32 bits".to_string());
        }
        let raw_size = align_up_u64(size as u64, FILE_ALIGNMENT as u64)?;
        if raw_size > u32::MAX as u64 {
            return Err("el tamaño de sección excede el límite PE".to_string());
        }
        let va = next_va as u32;
        let raw_ptr = next_raw as u32;
        let raw_size_u32 = raw_size as u32;
        let raw_end = (raw_ptr as u64)
            .checked_add(raw_size)
            .ok_or_else(|| "desbordamiento de tamaño de sección".to_string())?;
        if raw_end > u32::MAX as u64 {
            return Err("el archivo PE resultante excede 4 GiB".to_string());
        }
        new_sections.push(NewSection {
            name,
            data,
            virtual_size: size,
            virtual_address: va,
            raw_size: raw_size_u32,
            raw_ptr,
            characteristics: data_chars,
        });
        let extent = va as u64 + size.max(raw_size_u32) as u64;
        next_va = align_up_u64(extent, SECTION_ALIGNMENT as u64)?;
        next_raw = raw_end;
    }

    if next_va > u32::MAX as u64 {
        return Err("SizeOfImage excede el límite PE".to_string());
    }
    let new_size_of_image = next_va as u32;

    // Patch PE32+ headers.
    write_u16(&mut img, coff + 2, new_section_count as u16)?;
    // Clear DEBUG_STRIPPED so `file` reports a clean PE32+ image and mark the
    // image as RELOCS_STRIPPED-free + ASLR-capable (DYNAMIC_BASE). The bridge
    // itself is position-independent, so no base relocation table is needed.
    write_u16(
        &mut img,
        coff + 18,
        characteristics & !(IMAGE_FILE_DEBUG_STRIPPED | IMAGE_FILE_RELOCS_STRIPPED),
    )?;
    let old_dll_chars = u16_at(&img, opt + 70)?;
    write_u16(
        &mut img,
        opt + 70,
        old_dll_chars | IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA,
    )?;
    write_u32(&mut img, opt + 56, new_size_of_image)?;
    write_u32(&mut img, opt + 60, header_size as u32)?;
    write_u32(&mut img, opt + 64, 0)?; // checksum recomputed below
    write_u16(
        &mut img,
        opt + 68,
        if gui {
            IMAGE_SUBSYSTEM_WINDOWS_GUI
        } else {
            IMAGE_SUBSYSTEM_WINDOWS_CUI
        },
    )?;
    let _ = subsystem;
    let old_size_init = u32_at(&img, opt + 8)?;
    let added_init = new_sections
        .iter()
        .try_fold(0u32, |acc, s| acc.checked_add(s.raw_size))
        .ok_or_else(|| "desbordamiento en SizeOfInitializedData".to_string())?;
    let new_size_init = old_size_init
        .checked_add(added_init)
        .ok_or_else(|| "SizeOfInitializedData excede el límite PE".to_string())?;
    write_u32(&mut img, opt + 8, new_size_init)?;

    // Append the new section headers.
    for (i, sec) in new_sections.iter().enumerate() {
        let o = section_table + (num_sections + i) * 40;
        if o + 40 > img.len() {
            return Err("la tabla de secciones excede el archivo".to_string());
        }
        let hdr = &mut img[o..o + 40];
        hdr.fill(0);
        hdr[..sec.name.len()].copy_from_slice(sec.name);
        hdr[8..12].copy_from_slice(&sec.virtual_size.to_le_bytes());
        hdr[12..16].copy_from_slice(&sec.virtual_address.to_le_bytes());
        hdr[16..20].copy_from_slice(&sec.raw_size.to_le_bytes());
        hdr[20..24].copy_from_slice(&sec.raw_ptr.to_le_bytes());
        hdr[36..40].copy_from_slice(&sec.characteristics.to_le_bytes());
    }

    // Append padding + raw section contents, zero-padded to FileAlignment.
    // Reserve the final capacity once so Vec never reallocates while copying
    // the ELF payload.
    let final_raw_end = new_sections
        .last()
        .map(|s| s.raw_ptr as usize + s.raw_size as usize)
        .unwrap_or(img.len());
    if final_raw_end > img.len() {
        img.reserve_exact(final_raw_end - img.len());
    }
    for sec in &new_sections {
        let raw_ptr = sec.raw_ptr as usize;
        let raw_end = raw_ptr + sec.raw_size as usize;
        if img.len() < raw_ptr {
            img.resize(raw_ptr, 0);
        }
        if img.len() != raw_ptr {
            return Err("solapamiento interno al anexar sección PE".to_string());
        }
        img.extend_from_slice(sec.data);
        img.resize(raw_end, 0);
    }

    // Sort table entries? PE does not require sorted sections; keep order.
    // Recompute and store the standard PE/COFF checksum.
    let checksum = pe_checksum(&img, opt + 64)?;
    write_u32(&mut img, opt + 64, checksum)?;

    // Internal consistency checks against the Microsoft PE/COFF spec.
    let final_image = u32_at(&img, opt + 56)?;
    let final_headers = u32_at(&img, opt + 60)? as usize;
    let final_sections = u16_at(&img, coff + 2)? as usize;
    let final_table_end = section_table + final_sections * 40;
    if final_table_end > final_headers || final_table_end > img.len() {
        return Err("validación PE: la tabla de secciones no cabe en las cabeceras".to_string());
    }
    if final_image % SECTION_ALIGNMENT != 0 {
        return Err("validación PE: SizeOfImage no está alineado a SectionAlignment".to_string());
    }
    for i in 0..final_sections {
        let o = section_table + i * 40;
        let vsize = u32_at(&img, o + 8)?;
        let va = u32_at(&img, o + 12)?;
        let rsize = u32_at(&img, o + 16)?;
        let rptr = u32_at(&img, o + 20)?;
        if rsize > 0 {
            if rptr as usize % FILE_ALIGNMENT as usize != 0 {
                return Err(format!(
                    "validación PE: sección {i} con PointerToRawData no alineado"
                ));
            }
            if rptr as u64 + rsize as u64 > img.len() as u64 {
                return Err(format!(
                    "validación PE: sección {i} excede el archivo final"
                ));
            }
        }
        if va as usize % SECTION_ALIGNMENT as usize != 0 {
            return Err(format!(
                "validación PE: sección {i} con VirtualAddress no alineada"
            ));
        }
        if va as u64 + vsize.max(rsize) as u64 > final_image as u64 {
            return Err(format!(
                "validación PE: sección {i} excede SizeOfImage"
            ));
        }
    }
    let _ = existing;

    Ok(img)
}

fn pe_checksum(data: &[u8], checksum_offset: usize) -> Result<u32, String> {
    if checksum_offset + 4 > data.len() {
        return Err("checksum PE fuera de rango".to_string());
    }
    // The caller zeroes the 32-bit checksum field before computing, so reading
    // it as two zero words requires no branch in the hot loop.
    let mut sum: u64 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_le_bytes([chunk[0], chunk[1]]) as u64;
    }
    if let [last] = chunks.remainder() {
        sum += *last as u64;
    }
    // End-around carry fold (equivalent to folding after every 16-bit add;
    // the running u64 sum cannot overflow for PE images below 4 GiB).
    loop {
        let folded = (sum & 0xffff) + (sum >> 16);
        if folded == sum {
            break;
        }
        sum = folded;
    }
    sum += data.len() as u64;
    Ok((sum & 0xffff_ffff) as u32)
}

fn align_up_u64(value: u64, alignment: u64) -> Result<u64, String> {
    if alignment == 0 || !alignment.is_power_of_two() {
        return Err("alineación inválida".to_string());
    }
    let mask = alignment - 1;
    value
        .checked_add(mask)
        .map(|v| v & !mask)
        .ok_or_else(|| "desbordamiento al alinear tamaño PE".to_string())
}

// ---------------------------------------------------------------------------
// Bounds-checked little-endian helpers
// ---------------------------------------------------------------------------

fn u16_at(data: &[u8], off: usize) -> Result<u16, String> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| "offset fuera de rango".to_string())?;
    let slice = data
        .get(off..end)
        .ok_or_else(|| format!("lectura u16 fuera de rango en 0x{off:x}"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(data: &[u8], off: usize) -> Result<u32, String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| "offset fuera de rango".to_string())?;
    let slice = data
        .get(off..end)
        .ok_or_else(|| format!("lectura u32 fuera de rango en 0x{off:x}"))?;
    let mut b = [0u8; 4];
    b.copy_from_slice(slice);
    Ok(u32::from_le_bytes(b))
}

fn u64_at(data: &[u8], off: usize) -> Result<u64, String> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| "offset fuera de rango".to_string())?;
    let slice = data
        .get(off..end)
        .ok_or_else(|| format!("lectura u64 fuera de rango en 0x{off:x}"))?;
    let mut b = [0u8; 8];
    b.copy_from_slice(slice);
    Ok(u64::from_le_bytes(b))
}

fn write_u16(data: &mut [u8], off: usize, value: u16) -> Result<(), String> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| "offset fuera de rango".to_string())?;
    data.get_mut(off..end)
        .ok_or_else(|| format!("escritura u16 fuera de rango en 0x{off:x}"))?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn write_u32(data: &mut [u8], off: usize, value: u32) -> Result<(), String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| "offset fuera de rango".to_string())?;
    data.get_mut(off..end)
        .ok_or_else(|| format!("escritura u32 fuera de rango en 0x{off:x}"))?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_elf_input() {
        assert!(parse_elf_x86_64(b"not an elf").is_err());
        let mut junk = vec![0u8; 128];
        junk[..4].copy_from_slice(b"\x7fELF");
        junk[4] = ELFCLASS64;
        junk[5] = 1;
        junk[6] = 1;
        junk[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
        junk[16..18].copy_from_slice(&2u16.to_le_bytes());
        junk[54..56].copy_from_slice(&56u16.to_le_bytes());
        // e_phoff = 0, e_phnum = 0 -> valid header, no PT_LOAD entries
        let info = parse_elf_x86_64(&junk).expect("cabecera ELF mínima válida");
        assert_eq!(info.machine, EM_X86_64);
    }

    #[test]
    fn pe_injector_stays_fast_in_memory() {
        // Synthetic 1 MiB payload to exercise full-size section copies.
        let payload = vec![0x55u8; 1 << 20];
        let iterations = 20;
        let start = std::time::Instant::now();
        let mut last_len = 0usize;
        for _ in 0..iterations {
            let img = build_pe_image(&payload, false).expect("inyección PE");
            last_len = img.len();
        }
        let avg_ms = start.elapsed().as_secs_f64() * 1000.0 / iterations as f64;
        eprintln!(
            "inyección PE32+ en memoria: {avg_ms:.3} ms promedio ({iterations} iteraciones, {last_len} bytes)"
        );
        if !cfg!(debug_assertions) {
            assert!(avg_ms < 5.0, "inyección demasiado lenta: {avg_ms:.3} ms");
        }
    }
}
