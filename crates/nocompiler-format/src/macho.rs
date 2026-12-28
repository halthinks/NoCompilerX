//! Mach-O, thin and fat.
//!
//! A fat file is a big-endian index of thin ones; the requested architecture is
//! selected, or the first slice if none was asked for.
//!
//! `LC_FUNCTION_STARTS` is why this format is worth reading carefully: it lists
//! every function's start as a chain of ULEB128 deltas, it survives stripping,
//! and nothing else in a stripped Mach-O says where the functions are.

use std::collections::BTreeMap;

use nocompiler_core::{
    Addr, AddrRange, Arch, Bits, Caps, Endian, Error, Evidence, MemoryMap, Perms, Provenance,
    Reader, Result, Segment,
};

use crate::{
    Binding, Export, Format, FunctionHint, Import, LoadOptions, Object, Section, Symbol, SymbolKind,
};

const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const MH_MAGIC_32: u32 = 0xfeed_face;
const MH_CIGAM_32: u32 = 0xcefa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;

// Load commands.
const LC_SEGMENT: u32 = 0x01;
const LC_SYMTAB: u32 = 0x02;
const LC_SEGMENT_64: u32 = 0x19;
const LC_LOAD_DYLIB: u32 = 0x0c;
const LC_ID_DYLIB: u32 = 0x0d;
const LC_UUID: u32 = 0x1b;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_MAIN: u32 = 0x8000_0028;

// File types.
const MH_OBJECT: u32 = 1;
const MH_EXECUTE: u32 = 2;
const MH_DYLIB: u32 = 6;
const MH_BUNDLE: u32 = 8;
const MH_DSYM: u32 = 10;

// Header flags.
const MH_PIE: u32 = 0x0020_0000;

// nlist n_type.
const N_STAB: u8 = 0xe0;
const N_TYPE: u8 = 0x0e;
const N_EXT: u8 = 0x01;
const N_UNDF: u8 = 0x0;
const N_SECT: u8 = 0xe;

// Section flags: the low byte is the section type.
const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
const S_ZEROFILL: u32 = 0x1;

// Relocation flags and types (`<mach-o/reloc.h>`, `arm64/reloc.h`, `x86_64/reloc.h`).
const N_ABS: u8 = 0x2;
const R_SCATTERED: u32 = 0x8000_0000;
const ARM64_RELOC_BRANCH26: u8 = 2;
const ARM64_RELOC_ADDEND: u8 = 10;
const X86_64_RELOC_BRANCH: u8 = 2;

/// True when the buffer starts with any Mach-O magic, thin or fat.
pub fn is_macho(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    matches!(le, MH_MAGIC_64 | MH_CIGAM_64 | MH_MAGIC_32 | MH_CIGAM_32)
        || matches!(be, FAT_MAGIC | FAT_MAGIC_64)
}

/// Parse a Mach-O file.
pub fn load(data: &[u8], opts: &LoadOptions) -> Result<Object> {
    if !is_macho(data) {
        return Err(Error::NotRecognized { expected: "Mach-O" });
    }
    let head = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if matches!(head, FAT_MAGIC | FAT_MAGIC_64) {
        return load_fat(data, opts, head == FAT_MAGIC_64);
    }
    load_thin(data, opts, 0, data.len() as u64)
}

/// Pick a slice out of a fat file and load it.
///
/// The index is big-endian whatever the slices are, which is the one place a
/// reader of this format has to change byte order mid-file.
fn load_fat(data: &[u8], opts: &LoadOptions, wide: bool) -> Result<Object> {
    let r = Reader::new(data, Endian::Big);
    let mut h = r;
    h.skip("fat magic", 4)?;
    let count = h.u32("nfat_arch")?;
    opts.caps.check("fat slices", count as u64, 64)?;

    let step = if wide { 32 } else { 20 };
    let mut first: Option<(u64, u64)> = None;
    for i in 0..count as u64 {
        let mut a = r.slice_at("fat_arch", 8 + i * step, step)?;
        let cputype = a.u32("cputype")? as i32;
        let _sub = a.u32("cpusubtype")?;
        let offset = a.uword("offset", wide)?;
        let size = a.uword("size", wide)?;
        let arch = cpu_to_arch(cputype);
        if first.is_none() {
            first = Some((offset, size));
        }
        if opts.arch.as_ref().is_some_and(|want| *want == arch) {
            return load_fat_slice(data, opts, offset, size);
        }
    }
    let (at, size) = first.ok_or(Error::BadField {
        field: "nfat_arch",
        value: 0,
        reason: "means the file contains no slices at all",
    })?;
    let mut obj = load_fat_slice(data, opts, at, size)?;
    if count > 1 {
        obj.metadata.insert(
            "macho.fat".into(),
            format!("{count} slices; loaded the first, pass --arch to choose"),
        );
    }
    Ok(obj)
}

fn load_fat_slice(data: &[u8], opts: &LoadOptions, offset: u64, size: u64) -> Result<Object> {
    let raw_end = offset.checked_add(size).ok_or(Error::BadField {
        field: "fat_arch size",
        value: size,
        reason: "overflows past the end of the file",
    })?;
    let file_len = data.len() as u64;
    if offset > file_len {
        return Err(Error::BadField {
            field: "fat_arch offset",
            value: offset,
            reason: "starts past the end of the file",
        });
    }
    let slice_end = raw_end.min(file_len);
    let mut obj = load_thin(
        &data[..slice_end as usize],
        opts,
        offset,
        slice_end - offset,
    )?;
    if raw_end > file_len {
        obj.warnings
            .push("fat slice extends past the end of the file".into());
    }
    Ok(obj)
}

fn cpu_to_arch(cputype: i32) -> Arch {
    match cputype {
        0x0100_0007 => Arch::X86_64,
        7 => Arch::X86,
        0x0100_000c => Arch::AArch64,
        12 => Arch::Arm,
        other => Arch::Unknown(other as u32),
    }
}

fn file_type_name(t: u32) -> &'static str {
    match t {
        MH_OBJECT => "object",
        MH_EXECUTE => "executable",
        MH_DYLIB => "dylib",
        MH_BUNDLE => "bundle",
        MH_DSYM => "debug symbols",
        _ => "unknown",
    }
}

/// Parse one thin Mach-O, starting at `base` in the file within `slice_size` bytes.
fn load_thin(data: &[u8], opts: &LoadOptions, base: u64, slice_size: u64) -> Result<Object> {
    let caps = &opts.caps;
    let mut warnings = Vec::new();

    let magic = Reader::le(data).slice_at("magic", base, 4)?.u32("magic")?;
    let (wide, endian) = match magic {
        MH_MAGIC_64 => (true, Endian::Little),
        MH_CIGAM_64 => (true, Endian::Big),
        MH_MAGIC_32 => (false, Endian::Little),
        MH_CIGAM_32 => (false, Endian::Big),
        other => {
            return Err(Error::BadField {
                field: "mach_header magic",
                value: other as u64,
                reason: "is not a Mach-O magic number",
            });
        }
    };

    let r = Reader::new(data, endian);
    let mut h = r;
    let hdr_body = base.checked_add(4).ok_or(Error::BadField {
        field: "mach_header offset",
        value: base,
        reason: "overflows u64",
    })?;
    h.seek("mach_header", hdr_body)?;
    let cputype = h.u32("cputype")? as i32;
    let _cpusubtype = h.u32("cpusubtype")?;
    let filetype = h.u32("filetype")?;
    let ncmds = h.u32("ncmds")?;
    let sizeofcmds = h.u32("sizeofcmds")?;
    let flags = h.u32("flags")?;
    if wide {
        h.u32("reserved")?;
    }
    let cmds_at = h.pos();
    caps.check("load commands", ncmds as u64, caps.sections)?;

    let arch = cpu_to_arch(cputype);
    let bits = if wide { Bits::Bits64 } else { Bits::Bits32 };

    let mut memory = MemoryMap::new();
    let mut sections: Vec<Section> = Vec::new();
    // Sparse map keyed by 0-based section index so truncated section tables
    // preserve later 1-based `n_sect` indices without allocating empty slots.
    let mut raw_sections: BTreeMap<u64, SectionSlot> = BTreeMap::new();
    let mut next_section_idx: u64 = 0;
    let mut total_sections: u64 = 0;
    let mut metadata: BTreeMap<String, String> = BTreeMap::new();
    let mut symbols: Vec<Symbol> = Vec::new();
    let mut imports: Vec<Import> = Vec::new();
    let mut exports: Vec<Export> = Vec::new();
    let mut hints: Vec<FunctionHint> = Vec::new();
    let mut dylibs: Vec<String> = Vec::new();
    let mut main_entryoff: Option<u64> = None;
    let mut text_start: Option<Addr> = None;
    let mut text_seg_start: Option<Addr> = None;
    let mut text_seg_file_range: Option<(u64, u64)> = None;
    let mut function_starts: Option<(u64, u64)> = None;
    let mut symtab: Option<(u32, u32, u32, u32)> = None;
    // An object file lays every section at address zero, as ELF and COFF do.
    let relocatable = filetype == MH_OBJECT;
    let mut next_free = opts.base.map(|b| b.get()).unwrap_or(0x1_0000_0000);

    let mut at = cmds_at;
    let end = match cmds_at.checked_add(sizeofcmds as u64) {
        Some(e) => e,
        None => {
            warnings.push("load command table size overflows".into());
            r.len() as u64
        }
    };
    for _ in 0..ncmds {
        if at >= end {
            break;
        }
        let Ok(mut c) = r.slice_at("load command", at, 8) else {
            warnings.push("load commands run past the end of the file".into());
            break;
        };
        let cmd = c.u32("cmd")?;
        let size = c.u32("cmdsize")? as u64;
        if size < 8 {
            warnings.push(format!("load command {cmd:#x} claims {size} bytes"));
            break;
        }
        let Ok(body) = r.slice_at("load command body", at, size) else {
            break;
        };
        let Some(next_at) = at.checked_add(size) else {
            warnings.push("load command offset overflows".into());
            break;
        };
        at = next_at;

        match cmd {
            LC_SEGMENT | LC_SEGMENT_64 => {
                let seg_wide = cmd == LC_SEGMENT_64;
                let mut s = body;
                s.skip("cmd and cmdsize", 8)?;
                let name = fixed_name(s.bytes("segname", 16)?);
                let vmaddr = s.uword("vmaddr", seg_wide)?;
                let vmsize = s.uword("vmsize", seg_wide)?;
                let fileoff = s.uword("fileoff", seg_wide)?;
                let filesize = s.uword("filesize", seg_wide)?;
                let maxprot = s.u32("maxprot")?;
                let initprot = s.u32("initprot")?;
                let nsects = s.u32("nsects")?;
                let _segflags = s.u32("flags")?;
                let _ = (vmsize, maxprot);

                // A segment with no sections still maps, which is how
                // __PAGEZERO and __LINKEDIT appear.
                if nsects == 0 && filesize > 0 && !relocatable {
                    if let Some(range) = AddrRange::sized(Addr(vmaddr), filesize) {
                        match base.checked_add(fileoff) {
                            Some(seg_off) => {
                                let body = r
                                    .bytes_at("segment body", seg_off, filesize)
                                    .map(|b| b.to_vec())
                                    .unwrap_or_default();
                                memory.add(Segment::new(
                                    range,
                                    prot(initprot),
                                    name.clone(),
                                    seg_off,
                                    body,
                                )?);
                            }
                            None => {
                                warnings.push(format!(
                                    "segment {name} file offset {fileoff:#x} overflows"
                                ));
                            }
                        }
                    }
                }

                total_sections =
                    total_sections
                        .checked_add(nsects as u64)
                        .ok_or(Error::CapExceeded {
                            what: "sections",
                            requested: u64::MAX,
                            limit: caps.sections,
                        })?;
                caps.check("sections", total_sections, caps.sections)?;
                for idx in 0..nsects {
                    let sect_size = if seg_wide { 80 } else { 68 };
                    let Ok(mut sec) = s.slice_at("section", s.pos(), sect_size) else {
                        warnings.push(format!("segment {name} section table is truncated"));
                        next_section_idx += (nsects - idx) as u64;
                        break;
                    };
                    let sec_slot_idx = next_section_idx;
                    next_section_idx += 1;
                    s.skip("section", sect_size)?;
                    let sectname = fixed_name(sec.bytes("sectname", 16)?);
                    let segname = fixed_name(sec.bytes("segname", 16)?);
                    let addr = sec.uword("addr", seg_wide)?;
                    let size = sec.uword("size", seg_wide)?;
                    let offset = sec.u32("offset")? as u64;
                    let align = sec.u32("align")?;
                    let reloff = sec.u32("reloff")?;
                    let nreloc = sec.u32("nreloc")?;
                    let sflags = sec.u32("flags")?;

                    let exec = sflags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0;
                    let zerofill = sflags & 0xff == S_ZEROFILL;
                    let full = format!("{segname},{sectname}");

                    let va = if relocatable {
                        // A relocatable object gives every section address
                        // zero, so they are laid out here. The size is the
                        // file's to choose, and one large enough to wrap the
                        // address space would place the next section back
                        // inside this one: a later section would then appear
                        // to contain the earlier one's code.
                        let alignment = 1u64 << align.min(16);
                        let Some(a) = next_free.checked_next_multiple_of(alignment.max(1)) else {
                            warnings.push(format!("section {full} does not fit the address space"));
                            continue;
                        };
                        let Some(end) = a.checked_add(size) else {
                            warnings.push(format!("section {full} does not fit the address space"));
                            continue;
                        };
                        next_free = end;
                        a
                    } else {
                        addr
                    };
                    let Some(range) = AddrRange::sized(Addr(va), size) else {
                        warnings.push(format!("section {full} does not fit the address space"));
                        continue;
                    };
                    let Some(sec_file_offset) = base.checked_add(offset) else {
                        warnings.push(format!("section {full} file offset {offset:#x} overflows"));
                        continue;
                    };
                    let file_size = if zerofill { 0 } else { size };
                    let body = if zerofill {
                        Vec::new()
                    } else {
                        // A section whose bytes are not in the file is worth
                        // saying: without this the object reports a section of
                        // the declared size holding nothing, and a caller that
                        // trusts `file_size` gets a wrong answer with no
                        // signal. The ELF loader already warns at this point.
                        match r.bytes_at("section body", sec_file_offset, file_size) {
                            Ok(b) => b.to_vec(),
                            Err(e) => {
                                warnings.push(format!("section {full}: {e}"));
                                Vec::new()
                            }
                        }
                    };
                    if !range.is_empty() {
                        let perms = if relocatable {
                            Perms::new(true, !exec, exec)
                        } else {
                            prot(initprot)
                        };
                        memory.add(Segment::new(
                            range,
                            perms,
                            full.clone(),
                            sec_file_offset,
                            body,
                        )?);
                    }
                    if full == "__TEXT,__text" {
                        text_start = Some(Addr(va));
                    }
                    let obj_idx = sections.len();
                    sections.push(Section {
                        name: full,
                        range,
                        file_offset: sec_file_offset,
                        file_size,
                        exec,
                        write: !relocatable && prot(initprot).write,
                        kind: sflags,
                    });
                    raw_sections.insert(
                        sec_slot_idx,
                        SectionSlot {
                            obj_idx,
                            orig_addr: addr,
                            reloff,
                            nreloc,
                        },
                    );
                }
                if name == "__TEXT" && text_seg_start.is_none() {
                    text_seg_start = Some(Addr(vmaddr));
                    text_seg_file_range = Some((fileoff, filesize));
                }
                if name == "__TEXT" && text_start.is_none() {
                    text_start = Some(Addr(vmaddr));
                }
            }
            LC_SYMTAB => {
                let mut s = body;
                s.skip("cmd and cmdsize", 8)?;
                symtab = Some((
                    s.u32("symoff")?,
                    s.u32("nsyms")?,
                    s.u32("stroff")?,
                    s.u32("strsize")?,
                ));
            }
            LC_FUNCTION_STARTS => {
                let mut s = body;
                s.skip("cmd and cmdsize", 8)?;
                function_starts = Some((s.u32("dataoff")? as u64, s.u32("datasize")? as u64));
            }
            LC_MAIN => {
                let mut s = body;
                s.skip("cmd and cmdsize", 8)?;
                main_entryoff = Some(s.u64("entryoff")?);
            }
            LC_LOAD_DYLIB | LC_ID_DYLIB => {
                let mut s = body;
                s.skip("cmd and cmdsize", 8)?;
                let name_off = s.u32("name offset")? as u64;
                if let Ok(n) = body.cstr_at("dylib name", name_off, caps.string_len) {
                    let n = String::from_utf8_lossy(n).into_owned();
                    if cmd == LC_ID_DYLIB {
                        metadata.insert("macho.id".into(), n);
                    } else {
                        dylibs.push(n);
                    }
                }
            }
            LC_UUID => {
                if let Ok(u) = body.bytes_at("uuid", 8, 16) {
                    metadata.insert(
                        "macho.uuid".into(),
                        u.iter().map(|b| format!("{b:02x}")).collect(),
                    );
                }
            }
            _ => {}
        }
    }

    metadata.insert("macho.type".into(), file_type_name(filetype).into());
    if flags & MH_PIE != 0 {
        metadata.insert("macho.pie".into(), "true".into());
    }
    if !dylibs.is_empty() {
        metadata.insert("macho.dylibs".into(), dylibs.join(", "));
    }

    // LC_MAIN's entryoff is a file offset inside `__TEXT`, so its virtual
    // address is `vmaddr + (entryoff - fileoff)`. LC_FUNCTION_STARTS deltas
    // are relative to `__TEXT` vmaddr.
    let seg_base = text_seg_start;
    let entry = main_entryoff.and_then(|off| match seg_base {
        Some(base_addr) => {
            let rel = if let Some((fileoff, filesize)) = text_seg_file_range {
                let Some(end) = fileoff.checked_add(filesize) else {
                    warnings.push(format!(
                        "__TEXT file range {fileoff:#x} + {filesize:#x} overflows for LC_MAIN"
                    ));
                    return None;
                };
                if off < fileoff || off >= end {
                    warnings.push(format!(
                        "LC_MAIN entryoff {off:#x} is outside __TEXT ({fileoff:#x}..{end:#x})"
                    ));
                    return None;
                }
                off - fileoff
            } else {
                off
            };
            let res = base_addr.checked_add(rel);
            if res.is_none() {
                warnings.push(format!("LC_MAIN entryoff {off:#x} overflows __TEXT vmaddr"));
            }
            res
        }
        None => {
            warnings.push("LC_MAIN with no __TEXT segment to measure from".into());
            None
        }
    });

    let mut obj = Object {
        debug: None,
        format: Format::MachO,
        arch,
        endian,
        bits,
        entry,
        image_base: text_start.unwrap_or(Addr::ZERO),
        pic: flags & MH_PIE != 0 || filetype == MH_DYLIB,
        memory,
        sections,
        symbols: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
        function_hints: Vec::new(),
        metadata,
        warnings,
    };

    let mut x86_sym_offsets: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    if let Some((symoff, nsyms, stroff, strsize)) = symtab {
        read_symbols(
            &r,
            base,
            wide,
            symoff,
            nsyms,
            stroff,
            strsize,
            relocatable,
            total_sections,
            seg_base,
            &raw_sections,
            &mut x86_sym_offsets,
            &mut obj,
            &mut symbols,
            &mut imports,
            &mut exports,
            &mut hints,
            caps,
        );
    }
    if relocatable {
        apply_code_relocations(
            &r,
            (base, slice_size, end),
            wide,
            symtab,
            (&raw_sections, &x86_sym_offsets),
            &mut obj,
            caps,
        );
    }
    if let Some((off, size)) = function_starts {
        read_function_starts(&r, base, off, size, seg_base, &mut hints, &mut obj, caps);
    }

    obj.symbols = symbols;
    obj.imports = imports;
    obj.exports = exports;
    obj.function_hints = hints;
    if let Some(e) = obj.entry {
        obj.function_hints.push(FunctionHint {
            addr: e,
            size: None,
            name: Some("main".into()),
            provenance: Provenance::new(Evidence::EntryPoint),
        });
    }
    obj.normalize_symbols();
    obj.normalize_hints();
    Ok(obj)
}

fn prot(initprot: u32) -> Perms {
    Perms::new(initprot & 1 != 0, initprot & 2 != 0, initprot & 4 != 0)
}

/// A fixed-width name field, which is NUL-padded rather than NUL-terminated.
fn fixed_name(b: &[u8]) -> String {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Metadata preserved per raw 1-based Mach-O section slot.
///
/// Keeping one entry per header section ensures skipping an overflowing
/// section never shifts later sections' 1-based `n_sect` indices.
struct SectionSlot {
    obj_idx: usize,
    orig_addr: u64,
    reloff: u32,
    nreloc: u32,
}

/// Map a relocatable `MH_OBJECT` `nlist` `n_value` to its loaded address and
/// whether it lies strictly inside its own section (as opposed to one past the
/// end).
///
/// In Mach-O `MH_OBJECT`, `n_value` is a virtual address in the object's
/// single address space (including the section's header `addr`), not a
/// section-relative offset.
fn reloc_section_addr_info(
    nsect: u8,
    value: u64,
    sections: &[Section],
    raw_sections: &BTreeMap<u64, SectionSlot>,
) -> Option<(u64, bool)> {
    let slot = raw_sections.get(&(nsect.checked_sub(1)? as u64))?;
    let sec = sections.get(slot.obj_idx)?;
    let offset = value.checked_sub(slot.orig_addr)?;
    let len = sec.range.len();
    if offset > len {
        return None;
    }
    let addr = sec.range.start().get().checked_add(offset)?;
    Some((addr, offset < len))
}

fn reloc_section_addr(
    nsect: u8,
    value: u64,
    sections: &[Section],
    raw_sections: &BTreeMap<u64, SectionSlot>,
) -> Option<u64> {
    reloc_section_addr_info(nsect, value, sections, raw_sections).map(|(addr, _)| addr)
}

#[allow(clippy::too_many_arguments)]
fn read_symbols(
    r: &Reader<'_>,
    base: u64,
    wide: bool,
    symoff: u32,
    nsyms: u32,
    stroff: u32,
    strsize: u32,
    relocatable: bool,
    total_sections: u64,
    seg_base: Option<Addr>,
    raw_sections: &BTreeMap<u64, SectionSlot>,
    x86_sym_offsets: &mut BTreeMap<u64, Vec<u64>>,
    obj: &mut Object,
    symbols: &mut Vec<Symbol>,
    imports: &mut Vec<Import>,
    exports: &mut Vec<Export>,
    hints: &mut Vec<FunctionHint>,
    caps: &Caps,
) {
    if caps.check("symbols", nsyms as u64, caps.symbols).is_err() {
        obj.warnings
            .push(format!("{nsyms} symbols exceeds the cap; skipped"));
        return;
    }
    let Some(str_base) = base.checked_add(stroff as u64) else {
        obj.warnings.push("string table offset overflows".into());
        return;
    };
    let Ok(strings) = r.slice_at("string table", str_base, strsize as u64) else {
        obj.warnings.push("string table is not readable".into());
        return;
    };
    let Some(sym_base) = base.checked_add(symoff as u64) else {
        obj.warnings.push("symbol table offset overflows".into());
        return;
    };
    let step = if wide { 16 } else { 12 };

    for i in 0..nsyms as u64 {
        let Some(entry_off) = i.checked_mul(step).and_then(|d| sym_base.checked_add(d)) else {
            obj.warnings.push("symbol table offset overflows".into());
            break;
        };
        let Ok(mut s) = r.slice_at("nlist", entry_off, step) else {
            break;
        };
        let (Ok(strx), Ok(ntype), Ok(nsect), Ok(_desc)) = (
            s.u32("n_strx"),
            s.u8("n_type"),
            s.u8("n_sect"),
            s.u16("n_desc"),
        ) else {
            break;
        };
        let Ok(value) = s.uword("n_value", wide) else {
            break;
        };
        // Debug symbols describe source, not code.
        if ntype & N_STAB != 0 {
            continue;
        }
        let name = strings
            .cstr_at("symbol name", strx as u64, caps.string_len)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        // Mach-O prefixes C symbols with an underscore.
        let clean = name.strip_prefix('_').unwrap_or(&name).to_string();

        let kind_bits = ntype & N_TYPE;
        let external = ntype & N_EXT != 0;
        let undefined = kind_bits == N_UNDF;

        let (addr, invalid_sec_addr, inside_section) = if undefined {
            (Addr::ZERO, false, false)
        } else if kind_bits == N_SECT {
            if relocatable {
                match reloc_section_addr_info(nsect, value, &obj.sections, raw_sections) {
                    Some((a, inside)) => (Addr(a), false, inside),
                    None => {
                        obj.warnings.push(format!(
                            "symbol {clean} value {value:#x} is outside section {nsect}"
                        ));
                        (Addr::ZERO, true, false)
                    }
                }
            } else if nsect == 0
                || (nsect as u64) > total_sections
                || !raw_sections.contains_key(&(nsect as u64 - 1))
            {
                obj.warnings.push(format!(
                    "symbol {clean} value {value:#x} is outside section {nsect}"
                ));
                (Addr::ZERO, true, false)
            } else {
                let inside = raw_sections
                    .get(&(nsect as u64 - 1))
                    .and_then(|slot| obj.sections.get(slot.obj_idx))
                    .is_some_and(|sec| {
                        // Allow the Mach-O header symbol (`__mh_execute_header` etc.)
                        // which ld64 attaches to section 1 at the `__TEXT` segment base.
                        sec.range.contains(Addr(value))
                            || (nsect == 1
                                && seg_base == Some(Addr(value))
                                && !sec.range.is_empty()
                                && value < sec.range.start().get()
                                && sec.name.starts_with("__TEXT,"))
                    });
                (Addr(value), false, inside)
            }
        } else {
            (Addr(value), false, true)
        };

        if relocatable
            && obj.arch == Arch::X86_64
            && kind_bits == N_SECT
            && !invalid_sec_addr
            && inside_section
            && let Some(slot_key) = nsect.checked_sub(1).map(|k| k as u64)
            && let Some(slot) = raw_sections.get(&slot_key)
            && let Some(off) = value.checked_sub(slot.orig_addr)
        {
            x86_sym_offsets.entry(slot_key).or_default().push(off);
        }

        let in_code = !invalid_sec_addr
            && inside_section
            && addr != Addr::ZERO
            && obj.memory.is_executable(addr);
        let kind = if undefined {
            SymbolKind::Undefined
        } else if in_code {
            SymbolKind::Function
        } else {
            SymbolKind::Object
        };

        if undefined {
            imports.push(Import {
                name: clean.clone(),
                library: None,
                thunk: None,
            });
        } else if external && kind_bits == N_SECT && !invalid_sec_addr && inside_section {
            exports.push(Export {
                name: clean.clone(),
                addr,
                ordinal: None,
            });
        }
        if in_code {
            // An assembler temporary marks a place, not a function, and letting
            // one name a function hides the real name at the same address.
            let temporary = name.starts_with("ltmp")
                || name.starts_with("l_")
                || name.starts_with("L")
                || clean.starts_with("ltmp");
            hints.push(FunctionHint {
                addr,
                size: None,
                name: (!temporary).then(|| clean.clone()),
                provenance: Provenance::new(Evidence::SymbolTable),
            });
        }

        symbols.push(Symbol {
            name: clean,
            addr,
            size: 0,
            kind,
            binding: if external {
                Binding::Global
            } else {
                Binding::Local
            },
            dynamic: false,
        });
    }
}

/// `LC_FUNCTION_STARTS`: a chain of ULEB128 deltas from the text segment.
///
/// The best boundary evidence a Mach-O carries, and the only one a stripped
/// binary keeps.
#[allow(clippy::too_many_arguments)]
fn read_function_starts(
    r: &Reader<'_>,
    base: u64,
    off: u64,
    size: u64,
    text_start: Option<Addr>,
    hints: &mut Vec<FunctionHint>,
    obj: &mut Object,
    caps: &Caps,
) {
    let Some(start) = text_start else {
        obj.warnings
            .push("LC_FUNCTION_STARTS with no __TEXT to measure from".into());
        return;
    };
    let Some(fs_off) = base.checked_add(off) else {
        obj.warnings
            .push("LC_FUNCTION_STARTS offset overflows".into());
        return;
    };
    let Ok(mut d) = r.slice_at("function starts", fs_off, size) else {
        return;
    };
    let mut at = start.get();
    let mut count = 0u64;
    while d.remaining() > 0 {
        let Ok(delta) = d.uleb128("function start delta") else {
            break;
        };
        // A zero delta terminates the chain.
        if delta == 0 {
            break;
        }
        let Some(next) = at.checked_add(delta) else {
            break;
        };
        at = next;
        count += 1;
        if caps.check("function starts", count, caps.symbols).is_err() {
            break;
        }
        let addr = Addr(at);
        if obj.memory.is_executable(addr) {
            hints.push(FunctionHint {
                addr,
                size: None,
                name: None,
                provenance: Provenance::new(Evidence::MachFunctionStarts),
            });
        }
    }
}

/// Read the resolved virtual address of raw `nlist` entry `sym_idx`.
///
/// Mach-O relocations index the raw symbol table including `N_STAB` and
/// unnamed entries, so this cannot reuse the filtered `obj.symbols` slice.
fn nlist_addr(
    r: &Reader<'_>,
    base: u64,
    wide: bool,
    symtab: Option<(u32, u32)>,
    sym_idx: u32,
    sections: &[Section],
    raw_sections: &BTreeMap<u64, SectionSlot>,
) -> Option<u64> {
    let (symoff, nsyms) = symtab?;
    if sym_idx >= nsyms {
        return None;
    }
    let step = if wide { 16u64 } else { 12u64 };
    let off = base
        .checked_add(symoff as u64)?
        .checked_add((sym_idx as u64).checked_mul(step)?)?;
    let mut s = r.slice_at("nlist", off, step).ok()?;
    let _strx = s.u32("n_strx").ok()?;
    let ntype = s.u8("n_type").ok()?;
    let nsect = s.u8("n_sect").ok()?;
    let _desc = s.u16("n_desc").ok()?;
    let value = s.uword("n_value", wide).ok()?;
    if ntype & N_STAB != 0 {
        return None;
    }
    match ntype & N_TYPE {
        N_SECT => reloc_section_addr(nsect, value, sections, raw_sections),
        N_ABS => Some(value),
        _ => None,
    }
}

struct RelocTableInterval<'a> {
    slot_key: u64,
    base: u64,
    raw_end: u64,
    reloff: u32,
    name: &'a str,
}

struct X86Step {
    len: usize,
    branch_rel32_off: Option<usize>,
}

fn skip_x86_64_modrm(bytes: &[u8], mut p: usize) -> Option<(usize, u8)> {
    let modrm = *bytes.get(p)?;
    p += 1;
    let m = modrm >> 6;
    let reg = (modrm >> 3) & 7;
    let rm = modrm & 7;
    if m == 3 {
        return Some((p, reg));
    }
    if rm == 4 {
        let sib = *bytes.get(p)?;
        p += 1;
        if m == 0 && (sib & 7) == 5 {
            let end = p.checked_add(4)?;
            return (end <= bytes.len()).then_some((end, reg));
        }
    } else if m == 0 && rm == 5 {
        let end = p.checked_add(4)?;
        return (end <= bytes.len()).then_some((end, reg));
    }
    let disp = match m {
        0 => 0usize,
        1 => 1,
        2 => 4,
        _ => return None,
    };
    let end = p.checked_add(disp)?;
    (end <= bytes.len()).then_some((end, reg))
}

fn finish_x86_64_step(
    bytes: &[u8],
    end: usize,
    branch_rel32_off: Option<usize>,
) -> Option<X86Step> {
    if end == 0 || end > 15 || end > bytes.len() {
        return None;
    }
    Some(X86Step {
        len: end,
        branch_rel32_off,
    })
}

fn vex_evex_imm_len(map: u8, op: u8, is_evex: bool) -> Option<(bool, usize)> {
    match map {
        1 => {
            if op == 0x77 {
                // `vzeroupper` / `vzeroall` are VEX-only (invalid under EVEX).
                (!is_evex).then_some((false, 0))
            } else if matches!(op, 0x70..=0x73 | 0xc2 | 0xc4..=0xc6) {
                Some((true, 1))
            } else {
                Some((true, 0))
            }
        }
        2 => Some((true, 0)),
        3 => Some((true, 1)),
        _ => None,
    }
}

/// Minimal 64-bit x86 instruction-length step for verifying direct branch
/// relocations at real instruction boundaries. Rejects `0x66` operand-size
/// overrides and `0xf0` LOCK prefixes on `call`/`jmp`/`jcc`, tracks the last
/// `0xf2`/`0xf3` prefix for SSE4a `0x0f 0x78`/`0x0f 0x79` (failing closed on
/// `0xf3`, `LOCK`, `mod != 3` on `66`/`f2 0x0f 0x78`/`0x0f 0x79`, and non-`/0`
/// `EXTRQ` immediate form), rejects non-`/0` `0x8f` (AMD64 XOP / `#UD`),
/// invalid `0xc6`/`0xc7` extensions (keeping TSX `XABORT`/`XBEGIN` at `0xf8`),
/// register-form `0x8d` (`LEA`), `0xfe /2..=/7`, `0xff /7`, and register-form
/// far `0xff /3`/`/5`, and distinguishes immediate bytes (such as
/// `pushq $0x66; callq _target`) from opcode prefixes.
fn decode_x86_64_step(bytes: &[u8]) -> Option<X86Step> {
    let mut pos = 0usize;
    let mut opsize = false;
    let mut addrsize = false;
    let mut has_lock = false;
    let mut last_rep: Option<u8> = None;
    let mut has_vex_forbidden_prefix = false;
    while pos < bytes.len() && pos < 15 {
        match bytes[pos] {
            0x66 => {
                opsize = true;
                has_vex_forbidden_prefix = true;
            }
            0x67 => addrsize = true,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 => {}
            0xf0 => {
                has_lock = true;
                has_vex_forbidden_prefix = true;
            }
            0xf2 => {
                last_rep = Some(0xf2);
                has_vex_forbidden_prefix = true;
            }
            0xf3 => {
                last_rep = Some(0xf3);
                has_vex_forbidden_prefix = true;
            }
            _ => break,
        }
        pos += 1;
    }
    if let Some(&first) = bytes.get(pos)
        && matches!(first, 0xc4 | 0xc5 | 0x62)
    {
        if has_vex_forbidden_prefix {
            return None;
        }
        let (p, map, is_evex) = match first {
            0xc5 => (pos.checked_add(2)?, 1u8, false),
            0xc4 => (
                pos.checked_add(3)?,
                *bytes.get(pos.checked_add(1)?)? & 0x1f,
                false,
            ),
            _ => {
                let p0 = *bytes.get(pos.checked_add(1)?)?;
                // AVX-512 EVEX maps 1..=3 require P0[3] == 0.
                if (p0 & 0x08) != 0 {
                    return None;
                }
                (pos.checked_add(4)?, p0 & 0x07, true)
            }
        };
        let op = *bytes.get(p)?;
        let (has_modrm, imm) = vex_evex_imm_len(map, op, is_evex)?;
        let mut cur = p.checked_add(1)?;
        if has_modrm {
            cur = skip_x86_64_modrm(bytes, cur)?.0;
        }
        return finish_x86_64_step(bytes, cur.checked_add(imm)?, None);
    }
    let mut rex_w = false;
    if let Some(&b) = bytes.get(pos)
        && (0x40..=0x4f).contains(&b)
    {
        rex_w = (b & 0x08) != 0;
        pos += 1;
    }
    let op = *bytes.get(pos)?;
    pos += 1;

    let imm16_32 = if opsize && !rex_w { 2usize } else { 4usize };
    if op == 0x0f {
        let op2 = *bytes.get(pos)?;
        pos += 1;
        if op2 == 0x38 {
            let _op3 = *bytes.get(pos)?;
            pos += 1;
            let (end, _) = skip_x86_64_modrm(bytes, pos)?;
            return finish_x86_64_step(bytes, end, None);
        }
        if op2 == 0x3a {
            let _op3 = *bytes.get(pos)?;
            pos += 1;
            let (end, _) = skip_x86_64_modrm(bytes, pos)?;
            return finish_x86_64_step(bytes, end.checked_add(1)?, None);
        }
        return match op2 {
            0x80..=0x8f => {
                if opsize || has_lock {
                    return None;
                }
                finish_x86_64_step(bytes, pos.checked_add(4)?, Some(pos))
            }
            0x05..=0x09
            | 0x0b
            | 0x0e
            | 0x30..=0x35
            | 0x37
            | 0x77
            | 0xa0..=0xa2
            | 0xa8..=0xaa
            | 0xc8..=0xcf => finish_x86_64_step(bytes, pos, None),
            0x04 | 0x0a | 0x0c | 0x36 | 0x39 | 0x3b..=0x3f | 0x7a | 0x7b | 0xa6 | 0xa7 => None,
            0x0f | 0x70..=0x73 | 0xa4 | 0xac | 0xba | 0xc2 | 0xc4..=0xc6 => {
                let (end, _) = skip_x86_64_modrm(bytes, pos)?;
                finish_x86_64_step(bytes, end.checked_add(1)?, None)
            }
            0x78 => {
                if has_lock || last_rep == Some(0xf3) {
                    return None;
                }
                let modrm = *bytes.get(pos)?;
                let (end, reg) = skip_x86_64_modrm(bytes, pos)?;
                let modrm_mod = modrm >> 6;
                if last_rep == Some(0xf2) {
                    // AMD64 APM Vol 4: `INSERTQ imm8, imm8` (`F2 0F 78 /r ib ib`) requires `mod == 3`.
                    if modrm_mod != 3 {
                        return None;
                    }
                    finish_x86_64_step(bytes, end.checked_add(2)?, None)
                } else if opsize {
                    // AMD64 APM Vol 4: `EXTRQ imm8, imm8` (`66 0F 78 /0 ib ib`) requires `mod == 3` and `reg == 0`.
                    if modrm_mod != 3 || reg != 0 {
                        return None;
                    }
                    finish_x86_64_step(bytes, end.checked_add(2)?, None)
                } else {
                    finish_x86_64_step(bytes, end, None)
                }
            }
            0x79 => {
                // AMD64 APM Vol 4 / GNU objdump reject `LOCK`, `F3`, and `mod != 3`
                // on `66 0F 79` (`EXTRQ xmm1, xmm2`) and `F2 0F 79` (`INSERTQ xmm1, xmm2`),
                // while LLVM 21/23 permissively decode `vmwriteq`; fail closed.
                if has_lock || last_rep == Some(0xf3) {
                    return None;
                }
                let modrm = *bytes.get(pos)?;
                let (end, _) = skip_x86_64_modrm(bytes, pos)?;
                if (last_rep == Some(0xf2) || opsize) && (modrm >> 6) != 3 {
                    return None;
                }
                finish_x86_64_step(bytes, end, None)
            }
            _ => {
                let (end, _) = skip_x86_64_modrm(bytes, pos)?;
                finish_x86_64_step(bytes, end, None)
            }
        };
    }

    match op {
        0xe8 | 0xe9 => {
            if opsize || has_lock {
                return None;
            }
            finish_x86_64_step(bytes, pos.checked_add(4)?, Some(pos))
        }
        0x00..=0x03
        | 0x08..=0x0b
        | 0x10..=0x13
        | 0x18..=0x1b
        | 0x20..=0x23
        | 0x28..=0x2b
        | 0x30..=0x33
        | 0x38..=0x3b
        | 0x63
        | 0x84..=0x8c
        | 0x8e
        | 0xd0..=0xd3
        | 0xd8..=0xdf => {
            let (end, _) = skip_x86_64_modrm(bytes, pos)?;
            finish_x86_64_step(bytes, end, None)
        }
        0x8d => {
            // `LEA` requires a memory operand; `mod == 3` is `#UD`.
            let modrm = *bytes.get(pos)?;
            let (end, _) = skip_x86_64_modrm(bytes, pos)?;
            if (modrm >> 6) == 3 {
                return None;
            }
            finish_x86_64_step(bytes, end, None)
        }
        0xfe => {
            // Only `FE /0` (`INC r/m8`) and `FE /1` (`DEC r/m8`) are valid.
            let (end, reg) = skip_x86_64_modrm(bytes, pos)?;
            if reg > 1 {
                return None;
            }
            finish_x86_64_step(bytes, end, None)
        }
        0xff => {
            // `FF /7` is `#UD`, and far `CALL`/`JMP` (`FF /3`, `FF /5`) require memory operands.
            let modrm = *bytes.get(pos)?;
            let (end, reg) = skip_x86_64_modrm(bytes, pos)?;
            if reg == 7 || (matches!(reg, 3 | 5) && (modrm >> 6) == 3) {
                return None;
            }
            finish_x86_64_step(bytes, end, None)
        }
        0x8f => {
            // `POP r/m64` is strictly `8F /0`; non-zero `reg` is `#UD` on Intel64
            // or an AMD64 XOP 3-byte prefix (`map_select` 8..=10).
            let (end, reg) = skip_x86_64_modrm(bytes, pos)?;
            if reg != 0 {
                return None;
            }
            finish_x86_64_step(bytes, end, None)
        }
        0x04
        | 0x0c
        | 0x14
        | 0x1c
        | 0x24
        | 0x2c
        | 0x34
        | 0x3c
        | 0x6a
        | 0x70..=0x7f
        | 0xa8
        | 0xb0..=0xb7
        | 0xcd
        | 0xe0..=0xe7
        | 0xeb => finish_x86_64_step(bytes, pos.checked_add(1)?, None),
        0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x68 | 0xa9 => {
            finish_x86_64_step(bytes, pos.checked_add(imm16_32)?, None)
        }
        0x50..=0x5f
        | 0x6c..=0x6f
        | 0x90..=0x99
        | 0x9b..=0x9f
        | 0xa4..=0xa7
        | 0xaa..=0xaf
        | 0xc3
        | 0xc9
        | 0xcb
        | 0xcc
        | 0xcf
        | 0xd7
        | 0xec..=0xef
        | 0xf1
        | 0xf4
        | 0xf5
        | 0xf8..=0xfd => finish_x86_64_step(bytes, pos, None),
        0x69 => {
            let (end, _) = skip_x86_64_modrm(bytes, pos)?;
            finish_x86_64_step(bytes, end.checked_add(imm16_32)?, None)
        }
        0x6b | 0x80 | 0x83 | 0xc0 | 0xc1 => {
            let (end, _) = skip_x86_64_modrm(bytes, pos)?;
            finish_x86_64_step(bytes, end.checked_add(1)?, None)
        }
        0xc6 => {
            // `C6 /0` is `MOV r/m8, imm8`; `C6 F8 ib` is TSX `XABORT`. Other extensions are `#UD`.
            let modrm = *bytes.get(pos)?;
            let (end, reg) = skip_x86_64_modrm(bytes, pos)?;
            if reg != 0 && modrm != 0xf8 {
                return None;
            }
            finish_x86_64_step(bytes, end.checked_add(1)?, None)
        }
        0x81 => {
            let (end, _) = skip_x86_64_modrm(bytes, pos)?;
            finish_x86_64_step(bytes, end.checked_add(imm16_32)?, None)
        }
        0xc7 => {
            // `C7 /0` is `MOV r/m, imm16/32`; `C7 F8 imm` is TSX `XBEGIN`. Other extensions are `#UD`.
            let modrm = *bytes.get(pos)?;
            let (end, reg) = skip_x86_64_modrm(bytes, pos)?;
            if reg != 0 && modrm != 0xf8 {
                return None;
            }
            finish_x86_64_step(bytes, end.checked_add(imm16_32)?, None)
        }
        0xa0..=0xa3 => {
            let moffs = if addrsize { 4usize } else { 8usize };
            finish_x86_64_step(bytes, pos.checked_add(moffs)?, None)
        }
        0xb8..=0xbf => {
            let imm = if rex_w {
                8usize
            } else if opsize {
                2
            } else {
                4
            };
            finish_x86_64_step(bytes, pos.checked_add(imm)?, None)
        }
        0xc2 | 0xca => finish_x86_64_step(bytes, pos.checked_add(2)?, None),
        0xc8 => finish_x86_64_step(bytes, pos.checked_add(3)?, None),
        0xf6 => {
            let (end, reg) = skip_x86_64_modrm(bytes, pos)?;
            let imm = usize::from(reg <= 1);
            finish_x86_64_step(bytes, end.checked_add(imm)?, None)
        }
        0xf7 => {
            let (end, reg) = skip_x86_64_modrm(bytes, pos)?;
            let imm = if reg <= 1 { imm16_32 } else { 0 };
            finish_x86_64_step(bytes, end.checked_add(imm)?, None)
        }
        _ => None,
    }
}

/// Validate a sorted slice of `X86_64_RELOC_BRANCH` displacement offsets in one
/// forward pass per symbol-bounded code run (`O(sec_len + R)`).
fn validate_x86_64_branch_rel32(
    sec_bytes: &[u8],
    start_offsets: &[u64],
    sorted_rel_offs: &[u64],
) -> Vec<bool> {
    let mut results = Vec::with_capacity(sorted_rel_offs.len());
    let mut sym_idx = 0usize;
    let mut cursor = 0usize;
    let mut broken = false;
    let mut last_insn: Option<(usize, usize, Option<usize>)> = None;

    for &rel_off_u64 in sorted_rel_offs {
        let Ok(rel_off) = usize::try_from(rel_off_u64) else {
            results.push(false);
            continue;
        };
        if let Some((ins_start, ins_end, branch_off)) = last_insn
            && ins_start <= rel_off
            && rel_off < ins_end
        {
            results.push(branch_off == Some(rel_off - ins_start));
            continue;
        }
        if cursor > rel_off {
            results.push(false);
            continue;
        }
        let mut ok = false;
        loop {
            if broken {
                // Only restart at a symbol offset strictly past the broken cursor,
                // never into the middle of a live decoded instruction.
                while start_offsets
                    .get(sym_idx)
                    .is_some_and(|&s| s <= cursor as u64)
                {
                    sym_idx += 1;
                }
                if let Some(&next_start_u64) = start_offsets.get(sym_idx)
                    && next_start_u64 <= rel_off_u64
                    && let Ok(next_start) = usize::try_from(next_start_u64)
                {
                    cursor = next_start;
                    sym_idx += 1;
                    broken = false;
                    last_insn = None;
                } else {
                    break;
                }
            }
            if cursor > rel_off {
                break;
            }
            let Some(step) = decode_x86_64_step(&sec_bytes[cursor..]) else {
                broken = true;
                continue;
            };
            let ins_start = cursor;
            let ins_end = cursor + step.len;
            cursor = ins_end;
            last_insn = Some((ins_start, ins_end, step.branch_rel32_off));
            if rel_off < ins_end {
                ok = step.branch_rel32_off == Some(rel_off - ins_start);
                break;
            }
        }
        results.push(ok);
    }
    results
}

struct PendingArm64Branch {
    rel_off: u64,
    place: u64,
    word: u32,
    r_symbolnum: u32,
    addend: i64,
}

struct PendingX86Branch {
    rel_off: u64,
    place: u64,
    existing: [u8; 4],
    r_symbolnum: u32,
}

/// Apply direct branch relocations in an `MH_OBJECT` so intra-object calls
/// target the defined symbol instead of pointing back at themselves.
///
/// Undefined symbols (`N_UNDF`) are left untouched and counted in metadata
/// rather than given guessed addresses.
fn apply_code_relocations(
    r: &Reader<'_>,
    slice: (u64, u64, u64),
    wide: bool,
    symtab: Option<(u32, u32, u32, u32)>,
    reloc_sections: (&BTreeMap<u64, SectionSlot>, &BTreeMap<u64, Vec<u64>>),
    obj: &mut Object,
    caps: &Caps,
) {
    let (raw_sections, x86_sym_offsets) = reloc_sections;
    let (base, slice_size, cmds_end_raw) = slice;
    let mut applied: u64 = 0;
    let mut unresolved: u64 = 0;
    let mut unhandled: BTreeMap<u8, u64> = BTreeMap::new();
    let mut seen: u64 = 0;
    let mut patches: Vec<(Addr, Vec<u8>)> = Vec::new();
    let sections_snap = obj.sections.clone();
    let file_end = base
        .checked_add(slice_size)
        .map(|end| end.min(r.len() as u64))
        .unwrap_or(r.len() as u64);
    let cmds_end = cmds_end_raw.min(file_end);
    let step = if wide { 16u64 } else { 12u64 };
    let symtab_pair = symtab.map(|(symoff, nsyms, _, _)| (symoff, nsyms));
    let sym_range =
        symtab
            .filter(|&(_, nsyms, _, _)| nsyms > 0)
            .and_then(|(symoff, nsyms, _, _)| {
                let start = base.checked_add(symoff as u64)?;
                let end = (nsyms as u64)
                    .checked_mul(step)
                    .and_then(|len| start.checked_add(len))
                    .unwrap_or(file_end)
                    .min(file_end);
                (start < file_end).then_some((start, end))
            });
    let str_range =
        symtab
            .filter(|&(_, _, _, strsize)| strsize > 0)
            .and_then(|(_, _, stroff, strsize)| {
                let start = base.checked_add(stroff as u64)?;
                let end = start
                    .checked_add(strsize as u64)
                    .unwrap_or(file_end)
                    .min(file_end);
                (start < file_end).then_some((start, end))
            });

    // Pre-sort section data ranges and relocation table intervals once so
    // overlap detection and clamping run in O(S log S) instead of O(S^2).
    let mut data_ranges: Vec<(u64, u64, usize)> = sections_snap
        .iter()
        .enumerate()
        .filter_map(|(idx, data_sec)| {
            if data_sec.file_size == 0 {
                return None;
            }
            let sec_start = data_sec.file_offset;
            let sec_end = sec_start.saturating_add(data_sec.file_size).min(file_end);
            (sec_start < sec_end).then_some((sec_start, sec_end, idx))
        })
        .collect();
    data_ranges.sort_unstable_by_key(|&(start, end, idx)| (start, end, idx));
    let mut data_prefix_max: Vec<(u64, usize)> = Vec::with_capacity(data_ranges.len());
    for &(_, sec_end, idx) in &data_ranges {
        let best = match data_prefix_max.last().copied() {
            Some((prev_end, prev_idx)) if prev_end >= sec_end => (prev_end, prev_idx),
            _ => (sec_end, idx),
        };
        data_prefix_max.push(best);
    }

    let mut reloc_tables: Vec<RelocTableInterval<'_>> = raw_sections
        .iter()
        .filter_map(|(&slot_key, slot)| {
            if slot.nreloc == 0 {
                return None;
            }
            let table_base = base.checked_add(slot.reloff as u64)?;
            let raw_end = (slot.nreloc as u64)
                .checked_mul(8)
                .and_then(|len| table_base.checked_add(len))
                .unwrap_or(u64::MAX);
            let name = sections_snap
                .get(slot.obj_idx)
                .map(|s| s.name.as_str())
                .unwrap_or("another section");
            Some(RelocTableInterval {
                slot_key,
                base: table_base,
                raw_end,
                reloff: slot.reloff,
                name,
            })
        })
        .collect();
    reloc_tables.sort_unstable_by_key(|t| (t.base, t.slot_key));
    let mut reloc_prefix_max_valid_end: Vec<(u64, usize)> = Vec::with_capacity(reloc_tables.len());
    for (idx, t) in reloc_tables.iter().enumerate() {
        let valid_end = if t.raw_end <= file_end { t.raw_end } else { 0 };
        let best = match reloc_prefix_max_valid_end.last().copied() {
            Some((prev_end, prev_idx)) if prev_end >= valid_end => (prev_end, prev_idx),
            _ => (valid_end, idx),
        };
        reloc_prefix_max_valid_end.push(best);
    }

    for (&slot_key, slot) in raw_sections.iter() {
        let Some(sec) = sections_snap.get(slot.obj_idx) else {
            continue;
        };
        let (reloff, nreloc) = (slot.reloff, slot.nreloc);
        if nreloc == 0 || !sec.exec || sec.range.is_empty() {
            continue;
        }
        let Some(table_base) = base.checked_add(reloff as u64) else {
            obj.warnings.push(format!(
                "{} relocation offset {reloff:#x} overflows",
                sec.name
            ));
            continue;
        };
        if table_base < cmds_end {
            obj.warnings.push(format!(
                "{} relocation table at {reloff:#x} overlaps Mach-O header/load commands; ignored",
                sec.name
            ));
            continue;
        }
        let table_raw_end = (nreloc as u64)
            .checked_mul(8)
            .and_then(|len| table_base.checked_add(len))
            .unwrap_or(u64::MAX);
        let mut table_end_limit = file_end;
        if let Some((sym_start, sym_end)) = sym_range {
            if sym_start < table_base && table_base < sym_end {
                obj.warnings.push(format!(
                    "{} relocation table at {reloff:#x} overlaps symbol table; ignored",
                    sec.name
                ));
                continue;
            }
            if sym_start >= table_base {
                table_end_limit = table_end_limit.min(sym_start);
            }
        }
        if let Some((str_start, str_end)) = str_range {
            if str_start < table_base && table_base < str_end {
                obj.warnings.push(format!(
                    "{} relocation table at {reloff:#x} overlaps string table; ignored",
                    sec.name
                ));
                continue;
            }
            if str_start >= table_base {
                table_end_limit = table_end_limit.min(str_start);
            }
        }
        let data_idx = data_ranges.partition_point(|&(start, _, _)| start < table_base);
        if data_idx > 0 {
            let (max_end, ov_idx) = data_prefix_max[data_idx - 1];
            if max_end > table_base {
                obj.warnings.push(format!(
                    "{} relocation table at {reloff:#x} overlaps section {} data; ignored",
                    sec.name, sections_snap[ov_idx].name
                ));
                continue;
            }
        }
        if let Some(&(next_sec_start, _, _)) = data_ranges.get(data_idx) {
            table_end_limit = table_end_limit.min(next_sec_start);
        }

        let lo = reloc_tables.partition_point(|t| t.base < table_base);
        let hi = reloc_tables.partition_point(|t| t.base <= table_base);
        if hi - lo >= 2
            && let Some(other) = reloc_tables[lo..hi].iter().find(|t| t.slot_key != slot_key)
        {
            obj.warnings.push(format!(
                "{} relocation table at {reloff:#x} shares its offset with {}; ignored",
                sec.name, other.name
            ));
            continue;
        }
        // Any misaligned overlap with the first 8-byte entry of either table
        // is corrupt even if the other count runs past EOF.
        if lo > 0 {
            let prev = &reloc_tables[lo - 1];
            if table_base < prev.base.saturating_add(8) {
                obj.warnings.push(format!(
                    "{} relocation table at {reloff:#x} overlaps {} relocation table at {:#x}; ignored",
                    sec.name, prev.name, prev.reloff
                ));
                continue;
            }
            // Reject symmetric aligned overlaps when the earlier table's declared
            // range fits inside the slice; lying counts past EOF stay clamped below
            // so a later valid section table still parses cleanly.
            let (max_valid_end, ov_rt_idx) = reloc_prefix_max_valid_end[lo - 1];
            if max_valid_end > table_base {
                let ov = &reloc_tables[ov_rt_idx];
                obj.warnings.push(format!(
                    "{} relocation table at {reloff:#x} overlaps {} relocation table at {:#x}; ignored",
                    sec.name, ov.name, ov.reloff
                ));
                continue;
            }
        }
        if let Some(next) = reloc_tables.get(hi) {
            let misaligned_after = next.base < table_base.saturating_add(8);
            let aligned_after = next.base < table_raw_end && table_raw_end <= file_end;
            if misaligned_after || aligned_after {
                obj.warnings.push(format!(
                    "{} relocation table at {reloff:#x} overlaps {} relocation table at {:#x}; ignored",
                    sec.name, next.name, next.reloff
                ));
                continue;
            }
            table_end_limit = table_end_limit.min(next.base);
        }
        let avail_entries = table_end_limit.saturating_sub(table_base) / 8;
        let readable = (nreloc as u64).min(avail_entries);
        if (nreloc as u64) > avail_entries {
            obj.warnings.push(format!(
                "{} declares {nreloc} relocations, but only {avail_entries} fit before the next table or end of file; the rest are ignored",
                sec.name
            ));
        }
        let budget = caps.relocations.saturating_sub(seen);
        let count = readable.min(budget);
        if readable > budget {
            obj.warnings.push(format!(
                "{} declares {nreloc} relocations exceeding the cap; the rest are ignored",
                sec.name
            ));
            if budget == 0 {
                break;
            }
        }
        let mut pending_addend: Option<(u32, i64)> = None;
        let mut pending_arm64_branches: Vec<PendingArm64Branch> = Vec::new();
        let mut pending_x86_branches: Vec<PendingX86Branch> = Vec::new();

        for i in 0..count {
            seen += 1;
            let Some(off) = i.checked_mul(8).and_then(|d| table_base.checked_add(d)) else {
                obj.warnings.push(format!(
                    "{} relocation table offset overflows at entry {i}; the rest are ignored",
                    sec.name
                ));
                break;
            };
            let Ok(mut e) = r.slice_at("relocation_info", off, 8) else {
                obj.warnings.push(format!(
                    "{} relocation table is truncated at entry {i}; the rest are ignored",
                    sec.name
                ));
                break;
            };
            let (Ok(raw_addr), Ok(info)) = (e.u32("r_address"), e.u32("r_info")) else {
                obj.warnings.push(format!(
                    "{} relocation table is truncated at entry {i}; the rest are ignored",
                    sec.name
                ));
                break;
            };
            // Legacy 32-bit scattered relocation entries pack flags in r_address.
            if !wide && raw_addr & R_SCATTERED != 0 {
                pending_addend = None;
                continue;
            }
            let (r_symbolnum, r_pcrel, r_length, r_extern, r_type) = match r.endian() {
                Endian::Little => (
                    info & 0x00ff_ffff,
                    (info >> 24) & 1 != 0,
                    ((info >> 25) & 3) as u8,
                    (info >> 27) & 1 != 0,
                    ((info >> 28) & 0xf) as u8,
                ),
                Endian::Big => (
                    (info >> 8) & 0x00ff_ffff,
                    (info >> 7) & 1 != 0,
                    ((info >> 5) & 3) as u8,
                    (info >> 4) & 1 != 0,
                    (info & 0xf) as u8,
                ),
            };
            if obj.arch == Arch::AArch64 && r_type == ARM64_RELOC_ADDEND {
                if pending_addend.take().is_some() {
                    unresolved += 1;
                }
                if !r_extern && !r_pcrel && r_length == 2 {
                    // 24-bit signed addend applied to the immediately following
                    // relocation at the same r_address.
                    let signed = (((r_symbolnum << 8) as i32) >> 8) as i64;
                    pending_addend = Some((raw_addr, signed));
                } else {
                    unresolved += 1;
                }
                continue;
            }
            let addend = match pending_addend.take() {
                Some((addend_addr, value)) if addend_addr == raw_addr => value,
                Some(_) => {
                    unresolved += 1;
                    0
                }
                None => 0,
            };

            let rel_off = raw_addr as u64;
            if rel_off.saturating_add(4) > sec.range.len() {
                unresolved += 1;
                continue;
            }
            let Some(place) = sec.range.start().get().checked_add(rel_off) else {
                unresolved += 1;
                continue;
            };
            let Some(bytes) = obj.memory.slice(Addr(place), 4) else {
                unresolved += 1;
                continue;
            };
            let Ok(existing) = <[u8; 4]>::try_from(bytes) else {
                unresolved += 1;
                continue;
            };

            match (&obj.arch, r_type) {
                (Arch::AArch64, ARM64_RELOC_BRANCH26) if r_pcrel && r_length == 2 && r_extern => {
                    if rel_off & 3 != 0 {
                        unresolved += 1;
                        continue;
                    }
                    let word = u32::from_le_bytes(existing);
                    // Only patch unconditional direct `b` / `bl` instructions.
                    if word & 0x7c00_0000 != 0x1400_0000 {
                        unresolved += 1;
                        continue;
                    }
                    pending_arm64_branches.push(PendingArm64Branch {
                        rel_off,
                        place,
                        word,
                        r_symbolnum,
                        addend,
                    });
                }
                (Arch::X86_64, X86_64_RELOC_BRANCH) if r_pcrel && r_length == 2 && r_extern => {
                    pending_x86_branches.push(PendingX86Branch {
                        rel_off,
                        place,
                        existing,
                        r_symbolnum,
                    });
                }
                _ => *unhandled.entry(r_type).or_default() += 1,
            }
        }
        if pending_addend.is_some() {
            unresolved += 1;
        }
        if !pending_arm64_branches.is_empty() {
            pending_arm64_branches.sort_unstable_by_key(|b| b.rel_off);
            let mut iter = pending_arm64_branches.into_iter().peekable();
            while let Some(branch) = iter.next() {
                let mut dup_count = 1u64;
                while iter
                    .peek()
                    .is_some_and(|next| next.rel_off == branch.rel_off)
                {
                    iter.next();
                    dup_count += 1;
                }
                if dup_count > 1 {
                    obj.warnings.push(format!(
                        "{} has {dup_count} duplicate branch relocations at offset {:#x}; ignored",
                        sec.name, branch.rel_off
                    ));
                    unresolved += dup_count;
                    continue;
                }
                let Some(sym_addr) = nlist_addr(
                    r,
                    base,
                    wide,
                    symtab_pair,
                    branch.r_symbolnum,
                    &sections_snap,
                    raw_sections,
                ) else {
                    unresolved += 1;
                    continue;
                };
                let target = (sym_addr as i128) + (branch.addend as i128);
                if !(0..=u64::MAX as i128).contains(&target) {
                    unresolved += 1;
                    continue;
                }
                let rel = target - (branch.place as i128);
                if rel & 3 != 0 || !(-(1i128 << 27)..(1i128 << 27)).contains(&rel) {
                    unresolved += 1;
                    continue;
                }
                let imm = ((rel >> 2) as u32) & 0x03ff_ffff;
                patches.push((
                    Addr(branch.place),
                    ((branch.word & !0x03ff_ffff) | imm).to_le_bytes().to_vec(),
                ));
            }
        }
        if !pending_x86_branches.is_empty() {
            let Some(sec_bytes) = obj.memory.slice(sec.range.start(), sec.range.len()) else {
                unresolved += pending_x86_branches.len() as u64;
                continue;
            };
            pending_x86_branches.sort_unstable_by_key(|b| b.rel_off);
            let mut unique_branches: Vec<PendingX86Branch> =
                Vec::with_capacity(pending_x86_branches.len());
            let mut iter = pending_x86_branches.into_iter().peekable();
            while let Some(branch) = iter.next() {
                let mut dup_count = 1u64;
                while iter
                    .peek()
                    .is_some_and(|next| next.rel_off == branch.rel_off)
                {
                    iter.next();
                    dup_count += 1;
                }
                if dup_count > 1 {
                    obj.warnings.push(format!(
                        "{} has {dup_count} duplicate branch relocations at offset {:#x}; ignored",
                        sec.name, branch.rel_off
                    ));
                    unresolved += dup_count;
                    continue;
                }
                unique_branches.push(branch);
            }
            if !unique_branches.is_empty() {
                let mut starts: Vec<u64> =
                    Vec::with_capacity(1 + x86_sym_offsets.get(&slot_key).map_or(0, Vec::len));
                starts.push(0);
                if let Some(offs) = x86_sym_offsets.get(&slot_key) {
                    starts.extend(offs.iter().copied());
                }
                starts.sort_unstable();
                starts.dedup();
                let rel_offs: Vec<u64> = unique_branches.iter().map(|b| b.rel_off).collect();
                let valid = validate_x86_64_branch_rel32(sec_bytes, &starts, &rel_offs);
                for (branch, is_valid) in unique_branches.into_iter().zip(valid) {
                    if !is_valid {
                        unresolved += 1;
                        continue;
                    }
                    let Some(sym_addr) = nlist_addr(
                        r,
                        base,
                        wide,
                        symtab_pair,
                        branch.r_symbolnum,
                        &sections_snap,
                        raw_sections,
                    ) else {
                        unresolved += 1;
                        continue;
                    };
                    let implicit = i32::from_le_bytes(branch.existing) as i128;
                    let target = (sym_addr as i128) + implicit;
                    if !(0..=u64::MAX as i128).contains(&target) {
                        unresolved += 1;
                        continue;
                    }
                    let rel = target - ((branch.place as i128) + 4);
                    let Ok(disp) = i32::try_from(rel) else {
                        unresolved += 1;
                        continue;
                    };
                    patches.push((Addr(branch.place), disp.to_le_bytes().to_vec()));
                }
            }
        }
    }

    for (at, bytes) in patches {
        if obj.memory.patch(at, &bytes) {
            applied += 1;
        } else {
            unresolved += 1;
        }
    }
    if applied > 0 {
        obj.metadata
            .insert("macho.relocations.applied".into(), applied.to_string());
    }
    if unresolved > 0 {
        obj.metadata.insert(
            "macho.relocations.unresolved".into(),
            unresolved.to_string(),
        );
    }
    if !unhandled.is_empty() {
        let listed = unhandled
            .iter()
            .map(|(kind, n)| format!("type {kind}: {n}"))
            .collect::<Vec<_>>()
            .join(", ");
        obj.metadata
            .insert("macho.relocations.unhandled".into(), listed);
    }
}
