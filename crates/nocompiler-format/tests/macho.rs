//! Mach-O loading.
//!
//! There is no macOS linker here, so the objects come from clang, which
//! cross-compiles them without a sysroot, and the image path is exercised by a
//! synthesized file. `llvm-objdump` is the cross-check for the objects.

use std::path::{Path, PathBuf};
use std::process::Command;

use nocompiler_core::{Addr, Arch, Bits, Error, Evidence};
use nocompiler_format::{Format, LoadOptions, SymbolKind, load, macho};

fn corpus() -> Option<PathBuf> {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/build");
    d.is_dir().then(|| d.canonicalize().unwrap())
}

fn open(name: &str) -> Option<(nocompiler_format::Object, Vec<u8>)> {
    let p = corpus()?.join(name);
    let data = std::fs::read(&p).ok()?;
    let obj = load(&data, &LoadOptions::default())
        .unwrap_or_else(|e| panic!("loading {}: {e}", p.display()));
    Some((obj, data))
}

#[test]
fn an_arm64_object_loads() {
    let Some((obj, _)) = open("wide.macho.a64.o") else {
        return;
    };
    assert_eq!(obj.format, Format::MachO);
    assert_eq!(obj.arch, Arch::AArch64);
    assert_eq!(obj.bits, Bits::Bits64);
    assert_eq!(
        obj.metadata.get("macho.type").map(String::as_str),
        Some("object")
    );
    let text = obj
        .section("__TEXT,__text")
        .expect("no __TEXT,__text section");
    assert!(text.exec);
    assert!(obj.memory.is_executable(text.range.start()));
}

#[test]
fn an_x86_64_object_loads_on_an_aarch64_host() {
    let Some((obj, _)) = open("wide.macho.x64.o") else {
        return;
    };
    assert_eq!(obj.arch, Arch::X86_64);
    assert!(obj.symbols.iter().any(|s| s.name == "rotate"));
}

#[test]
fn the_underscore_prefix_is_removed() {
    // Mach-O prefixes C symbols with an underscore; a listing that shows
    // `_rotate` is showing an implementation detail of the format.
    let Some((obj, _)) = open("wide.macho.a64.o") else {
        return;
    };
    assert!(obj.symbols.iter().any(|s| s.name == "rotate"));
    assert!(
        !obj.symbols.iter().any(|s| s.name == "_rotate"),
        "the underscore was not removed"
    );
}

#[test]
fn assembler_temporaries_do_not_name_functions() {
    // clang emits `ltmp0` at the same address as the first real function.
    // Letting it win hides the name anyone actually wants.
    let Some((obj, _)) = open("wide.macho.a64.o") else {
        return;
    };
    for h in &obj.function_hints {
        if let Some(n) = &h.name {
            assert!(
                !n.starts_with("ltmp") && !n.starts_with("l_"),
                "{n} was used as a function name"
            );
        }
    }
    // And the real name is still there.
    assert!(
        obj.function_hints
            .iter()
            .any(|h| h.name.as_deref() == Some("arith8")),
        "the real name at that address was lost"
    );
}

#[test]
fn every_symbol_llvm_objdump_lists_is_found() {
    let Some((obj, _)) = open("wide.macho.a64.o") else {
        return;
    };
    let p = corpus().unwrap().join("wide.macho.a64.o");
    let Ok(out) = Command::new("llvm-objdump-18")
        .args(["-t"])
        .arg(&p)
        .output()
    else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut checked = 0;
    for line in text.lines() {
        // "0000000000000000 g     F __TEXT,__text _arith8"
        let Some(name) = line.split_whitespace().last() else {
            continue;
        };
        let Some(name) = name.strip_prefix('_') else {
            continue;
        };
        if !line.contains("__TEXT,__text") || name.is_empty() {
            continue;
        }
        assert!(
            obj.symbols.iter().any(|s| s.name == name),
            "llvm-objdump lists {name}, we do not"
        );
        checked += 1;
    }
    assert!(checked > 5, "only {checked} symbols compared");
}

#[test]
fn a_truncated_macho_never_panics() {
    let Some((_, data)) = open("wide.macho.a64.o") else {
        return;
    };
    let mut n = 1;
    while n < data.len() {
        let _ = load(&data[..n], &LoadOptions::default());
        n = (n * 2).max(n + 31);
    }
}

#[test]
fn corrupted_headers_never_panic() {
    let Some((_, mut data)) = open("wide.macho.a64.o") else {
        return;
    };
    for i in (0..0x400.min(data.len())).step_by(3) {
        let old = data[i];
        for v in [0xff, 0x00, 0x80] {
            data[i] = v;
            let _ = load(&data, &LoadOptions::default());
        }
        data[i] = old;
    }
}

#[test]
fn a_fat_header_with_a_lying_count_is_an_error_not_a_panic() {
    // Built by hand: the fat index is big-endian, and a count it cannot back
    // up is the obvious way to make a reader walk off the end.
    let mut data = Vec::new();
    data.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
    data.extend_from_slice(&0xffff_ffffu32.to_be_bytes());
    assert!(load(&data, &LoadOptions::default()).is_err());

    // A count of zero has no slice to load either.
    let mut empty = Vec::new();
    empty.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
    empty.extend_from_slice(&0u32.to_be_bytes());
    assert!(load(&empty, &LoadOptions::default()).is_err());
}

#[test]
fn is_macho_does_not_claim_an_elf_or_a_pe() {
    assert!(!macho::is_macho(b"\x7fELF\x02\x01\x01\x00"));
    assert!(!macho::is_macho(b"MZ\x90\x00\x03\x00\x00\x00"));
    assert!(!macho::is_macho(b"\xfe\xed"));
}

#[test]
fn function_starts_are_used_when_present() {
    // Objects carry no LC_FUNCTION_STARTS, so this only checks that the
    // evidence kind exists and is never invented where it is absent.
    let Some((obj, _)) = open("wide.macho.a64.o") else {
        return;
    };
    assert!(
        !obj.function_hints
            .iter()
            .any(|h| h.provenance.best == Evidence::MachFunctionStarts),
        "claimed LC_FUNCTION_STARTS evidence in an object file that has none"
    );
    assert!(!obj.function_hints.is_empty());
    assert!(obj.function_hints.iter().all(|h| h.addr != Addr::ZERO));
}

fn push_fixed16(buf: &mut Vec<u8>, s: &str) {
    let mut b = [0u8; 16];
    let n = s.len().min(16);
    b[..n].copy_from_slice(&s.as_bytes()[..n]);
    buf.extend_from_slice(&b);
}

fn push_reloc(
    buf: &mut Vec<u8>,
    r_address: u32,
    symbolnum: u32,
    pcrel: bool,
    len: u8,
    ext: bool,
    kind: u8,
) {
    let info = (symbolnum & 0x00ff_ffff)
        | ((pcrel as u32) << 24)
        | (((len & 3) as u32) << 25)
        | ((ext as u32) << 27)
        | (((kind & 0xf) as u32) << 28);
    buf.extend_from_slice(&r_address.to_le_bytes());
    buf.extend_from_slice(&info.to_le_bytes());
}

fn push_nlist64(buf: &mut Vec<u8>, strx: u32, ntype: u8, nsect: u8, nvalue: u64) {
    buf.extend_from_slice(&strx.to_le_bytes());
    buf.push(ntype);
    buf.push(nsect);
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&nvalue.to_le_bytes());
}

fn build_arm64_reloc_object(
    text: &[u8],
    relocs: &[(u32, u32, bool, u8, bool, u8)],
    extra_nreloc: u32,
) -> Vec<u8> {
    let header_size = 32usize;
    let seg_cmd_size = 72usize + 80usize;
    let sym_cmd_size = 24usize;
    let sizeofcmds = seg_cmd_size + sym_cmd_size;
    let text_off = header_size + sizeofcmds;
    let reloff = text_off + text.len();
    let symoff = reloff + relocs.len() * 8;
    let strings = b"\0_callee\0_ext\0\0";
    let nsyms = 3u32; // [0] N_STAB (skipped in obj.symbols), [1] _callee, [2] _ext (N_UNDF)
    let stroff = symoff + nsyms as usize * 16;

    let mut b = Vec::new();
    // mach_header_64: MH_MAGIC_64, CPU_TYPE_ARM64, subtype 0, MH_OBJECT, ncmds=2
    b.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    b.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&2u32.to_le_bytes());
    b.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    // LC_SEGMENT_64 (1 section: __TEXT,__text)
    b.extend_from_slice(&0x19u32.to_le_bytes());
    b.extend_from_slice(&(seg_cmd_size as u32).to_le_bytes());
    push_fixed16(&mut b, "");
    b.extend_from_slice(&0u64.to_le_bytes()); // vmaddr
    b.extend_from_slice(&(text.len() as u64).to_le_bytes()); // vmsize
    b.extend_from_slice(&(text_off as u64).to_le_bytes()); // fileoff
    b.extend_from_slice(&(text.len() as u64).to_le_bytes()); // filesize
    b.extend_from_slice(&7u32.to_le_bytes()); // maxprot
    b.extend_from_slice(&5u32.to_le_bytes()); // initprot
    b.extend_from_slice(&1u32.to_le_bytes()); // nsects
    b.extend_from_slice(&0u32.to_le_bytes()); // flags

    push_fixed16(&mut b, "__text");
    push_fixed16(&mut b, "__TEXT");
    b.extend_from_slice(&0u64.to_le_bytes()); // addr
    b.extend_from_slice(&(text.len() as u64).to_le_bytes()); // size
    b.extend_from_slice(&(text_off as u32).to_le_bytes()); // offset
    b.extend_from_slice(&2u32.to_le_bytes()); // align = 4
    b.extend_from_slice(&(reloff as u32).to_le_bytes());
    b.extend_from_slice(&((relocs.len() as u32).saturating_add(extra_nreloc)).to_le_bytes());
    b.extend_from_slice(&0x8000_0400u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    // LC_SYMTAB
    b.extend_from_slice(&0x02u32.to_le_bytes());
    b.extend_from_slice(&(sym_cmd_size as u32).to_le_bytes());
    b.extend_from_slice(&(symoff as u32).to_le_bytes());
    b.extend_from_slice(&nsyms.to_le_bytes());
    b.extend_from_slice(&(stroff as u32).to_le_bytes());
    b.extend_from_slice(&(strings.len() as u32).to_le_bytes());

    b.extend_from_slice(text);
    for &(addr, sym, pcrel, len, ext, kind) in relocs {
        push_reloc(&mut b, addr, sym, pcrel, len, ext, kind);
    }
    // Raw symbol 0: N_STAB entry (must not shift relocation symbol index)
    push_nlist64(&mut b, 0, 0x20, 0, 0);
    // Raw symbol 1: _callee at section 1 offset 0 (N_SECT | N_EXT)
    push_nlist64(&mut b, 1, 0x0f, 1, 0);
    // Raw symbol 2: _ext undefined (N_UNDF | N_EXT)
    push_nlist64(&mut b, 9, 0x01, 0, 0);
    b.extend_from_slice(strings);
    b
}

fn bl_target(obj: &nocompiler_format::Object, addr: u64) -> u64 {
    let bytes = obj.memory.slice(Addr(addr), 4).expect("instruction bytes");
    let word = u32::from_le_bytes(bytes.try_into().unwrap());
    assert_eq!(word & 0xfc00_0000, 0x9400_0000, "expected BL at {addr:#x}");
    let imm26 = ((word & 0x03ff_ffff) << 6) as i32 >> 6;
    (addr as i64 + (imm26 as i64) * 4) as u64
}

#[test]
fn arm64_reloc_branch26_patches_defined_callee_and_addend() {
    let mut text = Vec::new();
    // 0x0: ret (_callee)
    text.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());
    // 0x4: nop (_callee + 4)
    text.extend_from_slice(&0xd503_201fu32.to_le_bytes());
    // 0x8: bl +0 -> relocated to _callee (raw sym 1, after N_STAB at sym 0)
    text.extend_from_slice(&0x9400_0000u32.to_le_bytes());
    // 0xc: bl +0 -> ARM64_RELOC_ADDEND(+4) + _callee -> 0x1_0000_0004
    text.extend_from_slice(&0x9400_0000u32.to_le_bytes());
    // 0x10: bl +0 -> _ext (N_UNDF) -> must remain unresolved at self
    text.extend_from_slice(&0x9400_0000u32.to_le_bytes());

    let data = build_arm64_reloc_object(
        &text,
        &[
            (0x08, 1, true, 2, true, 2),
            (0x0c, 4, false, 2, false, 10),
            (0x0c, 1, true, 2, true, 2),
            (0x10, 2, true, 2, true, 2),
        ],
        0,
    );
    let obj = load(&data, &LoadOptions::default()).expect("load reloc object");
    assert_eq!(bl_target(&obj, 0x1_0000_0008), 0x1_0000_0000);
    assert_eq!(bl_target(&obj, 0x1_0000_000c), 0x1_0000_0004);
    assert_eq!(bl_target(&obj, 0x1_0000_0010), 0x1_0000_0010);
    assert_eq!(
        obj.metadata
            .get("macho.relocations.applied")
            .map(String::as_str),
        Some("2")
    );
    assert_eq!(
        obj.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("1")
    );
}

#[test]
fn arm64_reloc_out_of_bounds_and_lying_count_never_panic() {
    let mut text = Vec::new();
    text.extend_from_slice(&0x9400_0000u32.to_le_bytes());
    // Exact count: both entries are invalid (offset past section end, sym past nsyms).
    let exact = build_arm64_reloc_object(
        &text,
        &[(0x04, 1, true, 2, true, 2), (0x00, 99, true, 2, true, 2)],
        0,
    );
    let obj = load(&exact, &LoadOptions::default()).expect("load out-of-bounds reloc object");
    assert_eq!(bl_target(&obj, 0x1_0000_0000), 0x1_0000_0000);
    assert_eq!(
        obj.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("2")
    );

    // Lying nreloc past EOF stops cleanly without panicking.
    let lying = build_arm64_reloc_object(
        &text,
        &[(0x04, 1, true, 2, true, 2), (0x00, 99, true, 2, true, 2)],
        50,
    );
    let obj = load(&lying, &LoadOptions::default()).expect("load lying nreloc object");
    assert_eq!(bl_target(&obj, 0x1_0000_0000), 0x1_0000_0000);
    let unresolved: u64 = obj
        .metadata
        .get("macho.relocations.unresolved")
        .expect("expected unresolved count")
        .parse()
        .unwrap();
    assert!(unresolved >= 2, "unresolved={unresolved}");
}

#[test]
fn lc_main_and_function_starts_use_text_segment_vmaddr() {
    let header_size = 32usize;
    let seg_cmd_size = 72usize + 80usize;
    let main_cmd_size = 24usize;
    let fs_cmd_size = 16usize;
    let sizeofcmds = seg_cmd_size + main_cmd_size + fs_cmd_size;
    let text_fileoff = 0x400usize;
    let fs_off = text_fileoff + 4usize;
    let fs_bytes = [0x80u8, 0x08u8, 0x00u8]; // ULEB128 0x400, terminator 0

    let mut b = Vec::new();
    b.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    b.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    b.extend_from_slice(&3u32.to_le_bytes()); // ncmds
    b.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    // LC_SEGMENT_64 __TEXT at vmaddr 0x1_0000_0000 with __text at 0x1_0000_0400
    b.extend_from_slice(&0x19u32.to_le_bytes());
    b.extend_from_slice(&(seg_cmd_size as u32).to_le_bytes());
    push_fixed16(&mut b, "__TEXT");
    b.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
    b.extend_from_slice(&0x1000u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&0x404u64.to_le_bytes());
    b.extend_from_slice(&5u32.to_le_bytes());
    b.extend_from_slice(&5u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    push_fixed16(&mut b, "__text");
    push_fixed16(&mut b, "__TEXT");
    b.extend_from_slice(&0x1_0000_0400u64.to_le_bytes());
    b.extend_from_slice(&4u64.to_le_bytes());
    b.extend_from_slice(&(text_fileoff as u32).to_le_bytes());
    b.extend_from_slice(&2u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0x8000_0400u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    // LC_MAIN with entryoff 0x400 (file offset of __text)
    b.extend_from_slice(&0x8000_0028u32.to_le_bytes());
    b.extend_from_slice(&(main_cmd_size as u32).to_le_bytes());
    b.extend_from_slice(&0x400u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());

    // LC_FUNCTION_STARTS
    b.extend_from_slice(&0x26u32.to_le_bytes());
    b.extend_from_slice(&(fs_cmd_size as u32).to_le_bytes());
    b.extend_from_slice(&(fs_off as u32).to_le_bytes());
    b.extend_from_slice(&(fs_bytes.len() as u32).to_le_bytes());

    assert!(b.len() == header_size + sizeofcmds);
    b.resize(text_fileoff, 0);
    b.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
    b.extend_from_slice(&fs_bytes);

    let obj = load(&b, &LoadOptions::default()).expect("load MH_EXECUTE");
    assert_eq!(obj.entry, Some(Addr(0x1_0000_0400)));
    assert!(obj.function_hints.iter().any(|h| {
        h.provenance.best == Evidence::MachFunctionStarts && h.addr == Addr(0x1_0000_0400)
    }));
}

struct SynthSection<'a> {
    seg: &'a str,
    sect: &'a str,
    addr: u64,
    size_override: Option<u64>,
    align: u32,
    flags: u32,
    body: &'a [u8],
    relocs: &'a [(u32, u32, bool, u8, bool, u8)],
    extra_nreloc: u32,
    reloff_override: Option<u32>,
}

struct SynthSym<'a> {
    name: &'a str,
    ntype: u8,
    nsect: u8,
    nvalue: u64,
}

fn build_multisection_object(
    cputype: u32,
    sections: &[SynthSection<'_>],
    syms: &[SynthSym<'_>],
) -> Vec<u8> {
    let header_size = 32usize;
    let seg_cmd_size = 72usize + 80usize * sections.len();
    let sym_cmd_size = 24usize;
    let sizeofcmds = seg_cmd_size + sym_cmd_size;

    let mut body_off = header_size + sizeofcmds;
    let mut sec_fileoffs = Vec::with_capacity(sections.len());
    for s in sections {
        sec_fileoffs.push(body_off);
        body_off += s.body.len();
    }
    let mut rel_off = body_off;
    let mut sec_reloffs = Vec::with_capacity(sections.len());
    for s in sections {
        if s.relocs.is_empty() {
            sec_reloffs.push(s.reloff_override.unwrap_or(0));
        } else {
            sec_reloffs.push(s.reloff_override.unwrap_or(rel_off as u32));
            rel_off += s.relocs.len() * 8;
        }
    }
    let symoff = rel_off;
    let mut strings = vec![0u8];
    let mut strx = Vec::with_capacity(syms.len());
    for sym in syms {
        strx.push(strings.len() as u32);
        strings.extend_from_slice(sym.name.as_bytes());
        strings.push(0);
    }
    let stroff = symoff + syms.len() * 16;

    let mut b = Vec::new();
    b.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    b.extend_from_slice(&cputype.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes()); // MH_OBJECT
    b.extend_from_slice(&2u32.to_le_bytes()); // ncmds
    b.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    let total_body: u64 = sections.iter().map(|s| s.body.len() as u64).sum();
    b.extend_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    b.extend_from_slice(&(seg_cmd_size as u32).to_le_bytes());
    push_fixed16(&mut b, "");
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&total_body.to_le_bytes());
    b.extend_from_slice(&((header_size + sizeofcmds) as u64).to_le_bytes());
    b.extend_from_slice(&total_body.to_le_bytes());
    b.extend_from_slice(&7u32.to_le_bytes());
    b.extend_from_slice(&5u32.to_le_bytes());
    b.extend_from_slice(&(sections.len() as u32).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    for (i, s) in sections.iter().enumerate() {
        let size = s.size_override.unwrap_or(s.body.len() as u64);
        let nreloc = (s.relocs.len() as u32).saturating_add(s.extra_nreloc);
        push_fixed16(&mut b, s.sect);
        push_fixed16(&mut b, s.seg);
        b.extend_from_slice(&s.addr.to_le_bytes());
        b.extend_from_slice(&size.to_le_bytes());
        b.extend_from_slice(&(sec_fileoffs[i] as u32).to_le_bytes());
        b.extend_from_slice(&s.align.to_le_bytes());
        b.extend_from_slice(&sec_reloffs[i].to_le_bytes());
        b.extend_from_slice(&nreloc.to_le_bytes());
        b.extend_from_slice(&s.flags.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
    }

    b.extend_from_slice(&0x02u32.to_le_bytes()); // LC_SYMTAB
    b.extend_from_slice(&(sym_cmd_size as u32).to_le_bytes());
    b.extend_from_slice(&(symoff as u32).to_le_bytes());
    b.extend_from_slice(&(syms.len() as u32).to_le_bytes());
    b.extend_from_slice(&(stroff as u32).to_le_bytes());
    b.extend_from_slice(&(strings.len() as u32).to_le_bytes());

    for s in sections {
        b.extend_from_slice(s.body);
    }
    for s in sections {
        for &(addr, sym, pcrel, len, ext, kind) in s.relocs {
            push_reloc(&mut b, addr, sym, pcrel, len, ext, kind);
        }
    }
    for (i, sym) in syms.iter().enumerate() {
        push_nlist64(&mut b, strx[i], sym.ntype, sym.nsect, sym.nvalue);
    }
    b.extend_from_slice(&strings);
    b
}

fn b_or_bl_target(obj: &nocompiler_format::Object, addr: u64) -> u64 {
    let bytes = obj.memory.slice(Addr(addr), 4).expect("instruction bytes");
    let word = u32::from_le_bytes(bytes.try_into().unwrap());
    assert_eq!(
        word & 0x7c00_0000,
        0x1400_0000,
        "expected B/BL at {addr:#x}"
    );
    let imm26 = ((word & 0x03ff_ffff) << 6) as i32 >> 6;
    ((addr as i128) + (imm26 as i128) * 4) as u64
}

fn x86_call_target(obj: &nocompiler_format::Object, op_addr: u64) -> u64 {
    let bytes = obj.memory.slice(Addr(op_addr), 5).expect("call bytes");
    assert_eq!(bytes[0], 0xe8, "expected CALL rel32 at {op_addr:#x}");
    let disp = i32::from_le_bytes(bytes[1..5].try_into().unwrap());
    ((op_addr as i128) + 5 + (disp as i128)) as u64
}

#[test]
fn arm64_multisection_object_resolves_sec2_symbols_and_branches() {
    let mut sec1 = Vec::new();
    sec1.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // 0x0: bl _in_sec2
    sec1.extend_from_slice(&0x1400_0000u32.to_le_bytes()); // 0x4: b _bystander
    let sec2 = 0xd65f_03c0u32.to_le_bytes(); // 0x8: ret (_in_sec2)
    let sec3 = 0xd65f_03c0u32.to_le_bytes(); // 0xc: ret (_bystander)
    let data = build_multisection_object(
        0x0100_000c, // ARM64
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0x0,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &sec1,
                relocs: &[(0x0, 0, true, 2, true, 2), (0x4, 1, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__mycode",
                addr: 0x8,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &sec2,
                relocs: &[],
                extra_nreloc: 0,
                reloff_override: None,
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__text2",
                addr: 0xc,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &sec3,
                relocs: &[],
                extra_nreloc: 0,
                reloff_override: None,
            },
        ],
        &[
            SynthSym {
                name: "_in_sec2",
                ntype: 0x0f,
                nsect: 2,
                nvalue: 0x8,
            },
            SynthSym {
                name: "_bystander",
                ntype: 0x0f,
                nsect: 3,
                nvalue: 0xc,
            },
        ],
    );
    let obj = load(&data, &LoadOptions::default()).expect("load arm64 multisection object");
    assert_eq!(b_or_bl_target(&obj, 0x1_0000_0000), 0x1_0000_0008);
    assert_eq!(b_or_bl_target(&obj, 0x1_0000_0004), 0x1_0000_000c);
    let in_sec2 = obj.symbols.iter().find(|s| s.name == "in_sec2").unwrap();
    let bystander = obj.symbols.iter().find(|s| s.name == "bystander").unwrap();
    assert_eq!(in_sec2.addr, Addr(0x1_0000_0008));
    assert_eq!(bystander.addr, Addr(0x1_0000_000c));
    assert!(obj.memory.is_executable(in_sec2.addr));
    assert!(obj.memory.is_executable(bystander.addr));
    assert_eq!(
        obj.metadata
            .get("macho.relocations.applied")
            .map(String::as_str),
        Some("2")
    );
}

#[test]
fn x86_64_multisection_object_resolves_sec2_symbols_and_calls() {
    let sec1 = [0xe8u8, 0x00, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90]; // 0x0: call _in_sec2
    let sec2 = [0xc3u8, 0x90, 0x90, 0x90]; // 0x8: ret (_in_sec2)
    let sec3 = [0xc3u8, 0x90, 0x90, 0x90]; // 0xc: ret (_bystander)
    let data = build_multisection_object(
        0x0100_0007, // x86_64
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0x0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: &sec1,
                relocs: &[(0x1, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__mycode",
                addr: 0x8,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: &sec2,
                relocs: &[],
                extra_nreloc: 0,
                reloff_override: None,
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__text2",
                addr: 0xc,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: &sec3,
                relocs: &[],
                extra_nreloc: 0,
                reloff_override: None,
            },
        ],
        &[
            SynthSym {
                name: "_in_sec2",
                ntype: 0x0f,
                nsect: 2,
                nvalue: 0x8,
            },
            SynthSym {
                name: "_bystander",
                ntype: 0x0f,
                nsect: 3,
                nvalue: 0xc,
            },
        ],
    );
    let obj = load(&data, &LoadOptions::default()).expect("load x86_64 multisection object");
    assert_eq!(x86_call_target(&obj, 0x1_0000_0000), 0x1_0000_0008);
    assert_eq!(
        obj.symbols
            .iter()
            .find(|s| s.name == "in_sec2")
            .unwrap()
            .addr,
        Addr(0x1_0000_0008)
    );
    assert_eq!(
        obj.symbols
            .iter()
            .find(|s| s.name == "bystander")
            .unwrap()
            .addr,
        Addr(0x1_0000_000c)
    );
}

#[test]
fn arm64_overflowing_section_does_not_shift_later_nsect_indices() {
    let mut sec2 = Vec::new();
    sec2.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret (_callee)
    sec2.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // bl _callee
    let data = build_multisection_object(
        0x0100_000c,
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__huge",
                addr: 0x0,
                size_override: Some(u64::MAX),
                align: 0,
                flags: 0x1, // S_ZEROFILL
                body: &[],
                relocs: &[],
                extra_nreloc: 0,
                reloff_override: None,
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0x10,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &sec2,
                relocs: &[(0x4, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            },
        ],
        &[SynthSym {
            name: "_callee",
            ntype: 0x0f,
            nsect: 2,
            nvalue: 0x10,
        }],
    );
    let obj = load(&data, &LoadOptions::default()).expect("load with overflowing sec1");
    assert_eq!(
        obj.symbols
            .iter()
            .find(|s| s.name == "callee")
            .unwrap()
            .addr,
        Addr(0x1_0000_0000)
    );
    assert_eq!(bl_target(&obj, 0x1_0000_0004), 0x1_0000_0000);
}

#[test]
fn arm64_lying_nreloc_bounded_preserves_sec2_and_never_corrupts_ret() {
    let mut sec1 = Vec::new();
    sec1.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // 0x0: ret (must stay ret)
    sec1.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // 0x4: bl _callee
    let mut sec2 = Vec::new();
    sec2.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // 0x8: bl _callee
    let data = build_multisection_object(
        0x0100_000c,
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0x0,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &sec1,
                relocs: &[(0x4, 0, true, 2, true, 2)],
                extra_nreloc: u32::MAX - 1,
                reloff_override: None,
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__text2",
                addr: 0x8,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &sec2,
                relocs: &[(0x0, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            },
        ],
        &[SynthSym {
            name: "_callee",
            ntype: 0x0f,
            nsect: 1,
            nvalue: 0x0,
        }],
    );
    let obj = load(&data, &LoadOptions::default()).expect("load lying multisection object");
    let sec1_word = u32::from_le_bytes(
        obj.memory
            .slice(Addr(0x1_0000_0000), 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(sec1_word, 0xd65f_03c0, "ret was corrupted");
    assert_eq!(bl_target(&obj, 0x1_0000_0004), 0x1_0000_0000);
    assert_eq!(bl_target(&obj, 0x1_0000_0008), 0x1_0000_0000);
    assert_eq!(
        obj.metadata
            .get("macho.relocations.applied")
            .map(String::as_str),
        Some("2")
    );
    assert!(
        obj.warnings
            .iter()
            .any(|w| w.contains("fit before the next table or end of file")),
        "expected honest truncation warning, got {:?}",
        obj.warnings
    );
    assert!(
        !obj.warnings.iter().any(|w| w.contains("exceeding the cap")),
        "unexpected cap warning: {:?}",
        obj.warnings
    );

    // Direct BRANCH26 targeting `ret` must be rejected instead of becoming `svc #0`.
    let bad = build_arm64_reloc_object(
        &0xd65f_03c0u32.to_le_bytes(),
        &[(0x00, 1, true, 2, true, 2)],
        0,
    );
    let obj = load(&bad, &LoadOptions::default()).expect("load branch26 on ret");
    let word = u32::from_le_bytes(
        obj.memory
            .slice(Addr(0x1_0000_0000), 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(word, 0xd65f_03c0);
    assert_eq!(obj.metadata.get("macho.relocations.applied"), None);
    assert_eq!(
        obj.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("1")
    );

    // Overflowing/out-of-range reloff in sec1 continues to sec2.
    let bad_reloff = build_multisection_object(
        0x0100_000c,
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0x0,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &sec1,
                relocs: &[],
                extra_nreloc: 1,
                reloff_override: Some(u32::MAX),
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__text2",
                addr: 0x8,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &sec2,
                relocs: &[(0x0, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            },
        ],
        &[SynthSym {
            name: "_callee",
            ntype: 0x0f,
            nsect: 1,
            nvalue: 0x0,
        }],
    );
    let obj = load(&bad_reloff, &LoadOptions::default()).expect("load bad reloff");
    assert_eq!(bl_target(&obj, 0x1_0000_0008), 0x1_0000_0000);
    assert!(
        obj.warnings
            .iter()
            .any(|w| w.contains("fit before the next table or end of file"))
    );
}

#[test]
fn arm64_reloc_addend_validates_raddr_and_flags() {
    let mut text = Vec::new();
    text.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // 0x0: ret (_callee)
    text.extend_from_slice(&0xd503_201fu32.to_le_bytes()); // 0x4: nop
    text.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // 0x8: bl _callee

    for bad_addend in [
        (0x00, 4, false, 2, false, 10), // mismatched r_address
        (0x08, 4, false, 2, true, 10),  // r_extern=true
        (0x08, 4, true, 2, false, 10),  // r_pcrel=true
        (0x08, 4, false, 0, false, 10), // r_length!=2
    ] {
        let data = build_arm64_reloc_object(&text, &[bad_addend, (0x08, 1, true, 2, true, 2)], 0);
        let obj = load(&data, &LoadOptions::default()).expect("load bad addend");
        assert_eq!(
            bl_target(&obj, 0x1_0000_0008),
            0x1_0000_0000,
            "bad addend {bad_addend:?} was applied"
        );
        assert_eq!(
            obj.metadata
                .get("macho.relocations.unresolved")
                .map(String::as_str),
            Some("1"),
            "bad addend {bad_addend:?} not counted unresolved"
        );
    }

    // Trailing unpaired valid ADDEND in sec1 counts unresolved and must not leak to sec2.
    let sec2 = 0x9400_0000u32.to_le_bytes();
    let data = build_multisection_object(
        0x0100_000c,
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0x0,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &text,
                relocs: &[(0x00, 4, false, 2, false, 10)],
                extra_nreloc: 0,
                reloff_override: None,
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__text2",
                addr: 0xc,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &sec2,
                relocs: &[(0x00, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            },
        ],
        &[SynthSym {
            name: "_callee",
            ntype: 0x0f,
            nsect: 1,
            nvalue: 0x0,
        }],
    );
    let obj = load(&data, &LoadOptions::default()).expect("load trailing addend");
    assert_eq!(bl_target(&obj, 0x1_0000_000c), 0x1_0000_0000);
    assert_eq!(
        obj.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("1")
    );
}

#[test]
fn arm64_reloc_hardening_scattered_unaligned_and_i128_range() {
    let mut text = Vec::new();
    text.extend_from_slice(&0x9400_0000u32.to_le_bytes());
    text.extend_from_slice(&0x9400_0000u32.to_le_bytes());

    // On 64-bit Mach-O, bit 31 in r_address is not R_SCATTERED and must count unresolved.
    let scattered64 = build_arm64_reloc_object(&text, &[(0x8000_0000, 1, true, 2, true, 2)], 0);
    let obj = load(&scattered64, &LoadOptions::default()).expect("load bit31 r_address");
    assert_eq!(
        obj.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("1")
    );

    // Unaligned r_address=1 for ARM64_RELOC_BRANCH26 must be rejected.
    let unaligned = build_arm64_reloc_object(&text, &[(0x01, 1, true, 2, true, 2)], 0);
    let obj = load(&unaligned, &LoadOptions::default()).expect("load unaligned r_address");
    assert_eq!(bl_target(&obj, 0x1_0000_0000), 0x1_0000_0000);
    assert_eq!(obj.metadata.get("macho.relocations.applied"), None);
    assert_eq!(
        obj.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("1")
    );

    // N_ABS at 0xffff_ffff_ffff_fffc with place=0 would wrap to -4 under 64-bit wrapping_sub.
    let wrap = build_multisection_object(
        0x0100_000c,
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            addr: 0x0,
            size_override: None,
            align: 2,
            flags: 0x8000_0400,
            body: &0x9400_0000u32.to_le_bytes(),
            relocs: &[(0x00, 0, true, 2, true, 2)],
            extra_nreloc: 0,
            reloff_override: None,
        }],
        &[SynthSym {
            name: "_wrap",
            ntype: 0x03,
            nsect: 0,
            nvalue: 0xffff_ffff_ffff_fffc,
        }],
    );
    let opts = LoadOptions {
        base: Some(Addr(0)),
        ..LoadOptions::default()
    };
    let obj = load(&wrap, &opts).expect("load wrap N_ABS");
    assert_eq!(bl_target(&obj, 0), 0);
    assert_eq!(obj.metadata.get("macho.relocations.applied"), None);
    assert_eq!(
        obj.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("1")
    );
}

#[test]
fn lc_main_without_text_segment_warns_and_returns_none() {
    fn build_exec(segname: &str, entryoff: u64) -> Vec<u8> {
        let header_size = 32usize;
        let seg_cmd_size = 72usize + 80usize;
        let main_cmd_size = 24usize;
        let sizeofcmds = seg_cmd_size + main_cmd_size;
        let text_fileoff = 0x400usize;
        let mut b = Vec::new();
        b.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        b.extend_from_slice(&0x0100_000cu32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());

        b.extend_from_slice(&0x19u32.to_le_bytes());
        b.extend_from_slice(&(seg_cmd_size as u32).to_le_bytes());
        push_fixed16(&mut b, segname);
        b.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
        b.extend_from_slice(&0x1000u64.to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes());
        b.extend_from_slice(&0x404u64.to_le_bytes());
        b.extend_from_slice(&5u32.to_le_bytes());
        b.extend_from_slice(&5u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());

        push_fixed16(&mut b, "__text");
        push_fixed16(&mut b, "__TEXT");
        b.extend_from_slice(&0x1_0000_0400u64.to_le_bytes());
        b.extend_from_slice(&4u64.to_le_bytes());
        b.extend_from_slice(&(text_fileoff as u32).to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0x8000_0400u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());

        b.extend_from_slice(&0x8000_0028u32.to_le_bytes());
        b.extend_from_slice(&(main_cmd_size as u32).to_le_bytes());
        b.extend_from_slice(&entryoff.to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes());

        assert_eq!(b.len(), header_size + sizeofcmds);
        b.resize(text_fileoff, 0);
        b.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());
        b
    }

    let missing_seg = load(&build_exec("__FAKE", 0x400), &LoadOptions::default()).unwrap();
    assert_eq!(missing_seg.entry, None);
    assert!(
        missing_seg
            .warnings
            .iter()
            .any(|w| w.contains("LC_MAIN with no __TEXT segment")),
        "warnings={:?}",
        missing_seg.warnings
    );

    let oob_entry = load(&build_exec("__TEXT", 0x900), &LoadOptions::default()).unwrap();
    assert_eq!(oob_entry.entry, None);
    assert!(
        oob_entry
            .warnings
            .iter()
            .any(|w| w.contains("outside __TEXT")),
        "warnings={:?}",
        oob_entry.warnings
    );
}

#[test]
fn fat64_segment_fileoff_overflow_warns_without_panic() {
    let header_size = 32usize;
    let seg_cmd_size = 72usize;
    let mut thin = Vec::new();
    thin.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    thin.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    thin.extend_from_slice(&0u32.to_le_bytes());
    thin.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    thin.extend_from_slice(&1u32.to_le_bytes());
    thin.extend_from_slice(&(seg_cmd_size as u32).to_le_bytes());
    thin.extend_from_slice(&0u32.to_le_bytes());
    thin.extend_from_slice(&0u32.to_le_bytes());

    thin.extend_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    thin.extend_from_slice(&(seg_cmd_size as u32).to_le_bytes());
    push_fixed16(&mut thin, "__TEXT");
    thin.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
    thin.extend_from_slice(&0x1000u64.to_le_bytes());
    thin.extend_from_slice(&0xffff_ffff_ffff_ffb0u64.to_le_bytes()); // base + fileoff overflows u64
    thin.extend_from_slice(&0x100u64.to_le_bytes());
    thin.extend_from_slice(&5u32.to_le_bytes());
    thin.extend_from_slice(&5u32.to_le_bytes());
    thin.extend_from_slice(&0u32.to_le_bytes()); // nsects = 0
    thin.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(thin.len(), header_size + seg_cmd_size);
    thin.resize(0x100, 0);

    let mut fat = Vec::new();
    fat.extend_from_slice(&0xcafe_babfu32.to_be_bytes()); // FAT_MAGIC_64
    fat.extend_from_slice(&1u32.to_be_bytes());
    fat.extend_from_slice(&0x0100_000cu32.to_be_bytes());
    fat.extend_from_slice(&0u32.to_be_bytes());
    fat.extend_from_slice(&0x100u64.to_be_bytes()); // offset
    fat.extend_from_slice(&(thin.len() as u64).to_be_bytes()); // size
    fat.extend_from_slice(&0u32.to_be_bytes()); // align
    fat.extend_from_slice(&0u32.to_be_bytes()); // reserved
    fat.resize(0x100, 0);
    fat.extend_from_slice(&thin);

    let obj = load(&fat, &LoadOptions::default()).expect("overflowing segment fileoff warns");
    assert!(
        obj.warnings
            .iter()
            .any(|w| w.contains("file offset") && w.contains("overflows")),
        "warnings={:?}",
        obj.warnings
    );

    // fat_arch itself overflowing offset + size must return Err cleanly.
    let mut bad_fat = Vec::new();
    bad_fat.extend_from_slice(&0xcafe_babfu32.to_be_bytes());
    bad_fat.extend_from_slice(&1u32.to_be_bytes());
    bad_fat.extend_from_slice(&0x0100_000cu32.to_be_bytes());
    bad_fat.extend_from_slice(&0u32.to_be_bytes());
    bad_fat.extend_from_slice(&0xffff_ffff_ffff_ffb0u64.to_be_bytes());
    bad_fat.extend_from_slice(&0x100u64.to_be_bytes());
    bad_fat.extend_from_slice(&0u32.to_be_bytes());
    bad_fat.extend_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        load(&bad_fat, &LoadOptions::default()),
        Err(Error::BadField {
            field: "fat_arch size",
            ..
        })
    ));
}

#[test]
fn fat_slice0_cannot_read_slice1_bytes_as_relocations() {
    let mut slice0_body = Vec::new();
    slice0_body.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // 0x0: bl +0
    slice0_body.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // 0x4: ret (_callee)
    let mut slice0 = build_multisection_object(
        0x0100_000c,
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            addr: 0x0,
            size_override: None,
            align: 2,
            flags: 0x8000_0400,
            body: &slice0_body,
            relocs: &[],
            extra_nreloc: 1,
            reloff_override: Some(0x100), // points straight into slice 1 at 0x200
        }],
        &[SynthSym {
            name: "_callee",
            ntype: 0x0f,
            nsect: 1,
            nvalue: 0x4, // non-zero so unpatched bl +0 (0x1_0000_0000) cannot match
        }],
    );
    assert!(slice0.len() <= 0x100, "slice0={}", slice0.len());
    slice0.resize(0x100, 0);

    // Slice 1 starts with bytes that decode as ARM64_RELOC_BRANCH26 at r_address=0, sym=0.
    let mut slice1 = Vec::new();
    push_reloc(&mut slice1, 0, 0, true, 2, true, 2);
    slice1.resize(0x100, 0);

    let mut fat = Vec::new();
    fat.extend_from_slice(&0xcafe_babeu32.to_be_bytes()); // FAT_MAGIC
    fat.extend_from_slice(&2u32.to_be_bytes());
    // slice 0
    fat.extend_from_slice(&0x0100_000cu32.to_be_bytes());
    fat.extend_from_slice(&0u32.to_be_bytes());
    fat.extend_from_slice(&0x100u32.to_be_bytes());
    fat.extend_from_slice(&0x100u32.to_be_bytes());
    fat.extend_from_slice(&0u32.to_be_bytes());
    // slice 1
    fat.extend_from_slice(&0x0100_0007u32.to_be_bytes());
    fat.extend_from_slice(&0u32.to_be_bytes());
    fat.extend_from_slice(&0x200u32.to_be_bytes());
    fat.extend_from_slice(&0x100u32.to_be_bytes());
    fat.extend_from_slice(&0u32.to_be_bytes());
    fat.resize(0x100, 0);
    fat.extend_from_slice(&slice0);
    fat.extend_from_slice(&slice1);

    let obj = load(&fat, &LoadOptions::default()).expect("load fat slice 0");
    assert_eq!(obj.metadata.get("macho.relocations.applied"), None);
    assert_eq!(bl_target(&obj, 0x1_0000_0000), 0x1_0000_0000);
    assert!(
        obj.warnings
            .iter()
            .any(|w| w.contains("only 0 fit before the next table or end of file")),
        "warnings={:?}",
        obj.warnings
    );
}

#[test]
fn duplicate_reloff_and_nsyms0_strtab_are_bounded() {
    let mut sec1 = Vec::new();
    sec1.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // 0x0: bl +0
    sec1.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // 0x4: ret
    let sec2 = 0x9400_0000u32.to_le_bytes(); // 0x8: bl +0
    // Header (32) + seg (72 + 160) + symtab (24) + bodies (12) = 300
    let shared_reloff = 300u32;
    let hijack = build_multisection_object(
        0x0100_000c,
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0x0,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &sec1,
                relocs: &[],
                extra_nreloc: u32::MAX,
                reloff_override: Some(shared_reloff),
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__sec2",
                addr: 0x8,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &sec2,
                relocs: &[(0x0, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: Some(shared_reloff),
            },
        ],
        &[SynthSym {
            name: "_caller",
            ntype: 0x0f,
            nsect: 1,
            nvalue: 0x4, // non-zero so neither unpatched bl +0 (0x0 or 0x8) matches
        }],
    );
    let obj = load(&hijack, &LoadOptions::default()).expect("load duplicate reloff");
    assert_eq!(obj.metadata.get("macho.relocations.applied"), None);
    assert_eq!(bl_target(&obj, 0x1_0000_0000), 0x1_0000_0000);
    assert_eq!(bl_target(&obj, 0x1_0000_0008), 0x1_0000_0008);
    assert!(
        obj.warnings.iter().any(|w| w.contains("shares its offset")),
        "warnings={:?}",
        obj.warnings
    );

    // nsyms == 0 with strsize > 0 must still clamp relocations at stroff.
    let mut no_syms = build_multisection_object(
        0x0100_000c,
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            addr: 0x0,
            size_override: None,
            align: 2,
            flags: 0x8000_0400,
            body: &0x9400_0000u32.to_le_bytes(),
            relocs: &[],
            extra_nreloc: u32::MAX,
            reloff_override: Some(32 + 72 + 80 + 24 + 4),
        }],
        &[],
    );
    // Grow strtab with non-zero bytes so reading it would produce unhandled reloc entries.
    let stroff_field = 32 + 72 + 80 + 16;
    let strsize_field = stroff_field + 4;
    let stroff = u32::from_le_bytes(no_syms[stroff_field..stroff_field + 4].try_into().unwrap());
    let extra_str = b"ABCDEFGHIJKLMNOP";
    no_syms.truncate(stroff as usize);
    no_syms.extend_from_slice(extra_str);
    no_syms[strsize_field..strsize_field + 4]
        .copy_from_slice(&(extra_str.len() as u32).to_le_bytes());

    let obj = load(&no_syms, &LoadOptions::default()).expect("load nsyms=0 lying nreloc");
    assert_eq!(obj.metadata.get("macho.relocations.applied"), None);
    assert_eq!(obj.metadata.get("macho.relocations.unhandled"), None);
    assert!(
        obj.warnings
            .iter()
            .any(|w| w.contains("only 0 fit before the next table or end of file")),
        "warnings={:?}",
        obj.warnings
    );
}

#[test]
fn reloc_section_addr_rejects_oob_and_underflow_and_non_sect_nsect() {
    let mut sec1 = Vec::new();
    sec1.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // 0x0: bl _caller (OOB n_value)
    sec1.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // 0x4: bl _nosect_nsect (N_SECT, n_sect=0)
    sec1.extend_from_slice(&[0u8; 8]); // len = 0x10
    let sec2 = 0xd65f_03c0u32.to_le_bytes(); // addr = 0x10, len = 0x4
    let data = build_multisection_object(
        0x0100_000c,
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0x0,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &sec1,
                relocs: &[(0x0, 0, true, 2, true, 2), (0x4, 4, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__mycode",
                addr: 0x10,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &sec2,
                relocs: &[],
                extra_nreloc: 0,
                reloff_override: None,
            },
        ],
        &[
            SynthSym {
                name: "_caller",
                ntype: 0x0f,
                nsect: 1,
                nvalue: 0x50, // past sec1 end (0x10)
            },
            SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 2,
                nvalue: 0x04, // below sec2 orig_addr (0x10)
            },
            SynthSym {
                name: "_end_lbl",
                ntype: 0x0f,
                nsect: 1,
                nvalue: 0x10, // exact end-of-section label (valid addr, not inside sec1)
            },
            SynthSym {
                name: "_abs_nsect",
                ntype: 0x03, // N_ABS | N_EXT with bogus nsect=1
                nsect: 1,
                nvalue: 0x42,
            },
            SynthSym {
                name: "_nosect_nsect",
                ntype: 0x0f, // N_SECT | N_EXT with invalid NO_SECT (n_sect=0)
                nsect: 0,
                nvalue: 0x10, // points into sec2 exec memory if unchecked
            },
        ],
    );
    let obj = load(&data, &LoadOptions::default()).expect("load oob n_value");
    let sym = |name| obj.symbols.iter().find(|s| s.name == name).unwrap();
    assert_eq!(sym("caller").addr, Addr::ZERO);
    assert_eq!(sym("target").addr, Addr::ZERO);
    assert_eq!(sym("end_lbl").addr, Addr(0x1_0000_0010));
    assert_eq!(sym("end_lbl").kind, SymbolKind::Object);
    assert!(
        !obj.function_hints
            .iter()
            .any(|h| h.name.as_deref() == Some("end_lbl")),
        "one-past-the-end label leaked into function_hints: {:?}",
        obj.function_hints
    );
    assert_eq!(sym("abs_nsect").addr, Addr(0x42));
    assert!(
        !obj.exports.iter().any(|e| e.name == "abs_nsect"),
        "N_ABS symbol leaked into exports: {:?}",
        obj.exports
    );
    assert_eq!(sym("nosect_nsect").addr, Addr::ZERO);
    assert_eq!(sym("nosect_nsect").kind, SymbolKind::Object);
    assert!(
        !obj.exports.iter().any(|e| e.name == "nosect_nsect"),
        "N_SECT n_sect=0 symbol leaked into exports: {:?}",
        obj.exports
    );
    assert!(
        !obj.function_hints
            .iter()
            .any(|h| h.name.as_deref() == Some("nosect_nsect")),
        "N_SECT n_sect=0 symbol leaked into function_hints: {:?}",
        obj.function_hints
    );
    assert_eq!(bl_target(&obj, 0x1_0000_0000), 0x1_0000_0000);
    assert_eq!(bl_target(&obj, 0x1_0000_0004), 0x1_0000_0004);
    assert_eq!(obj.metadata.get("macho.relocations.applied"), None);
    assert_eq!(
        obj.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("2")
    );
    assert!(obj.warnings.iter().any(|w| w.contains("caller")));
    assert!(obj.warnings.iter().any(|w| w.contains("target")));
    assert!(
        obj.warnings
            .iter()
            .any(|w| w.contains("nosect_nsect") && w.contains("section 0")),
        "warnings={:?}",
        obj.warnings
    );
}

#[test]
fn lc_main_with_nonzero_text_fileoff_subtracts_fileoff() {
    let header_size = 32usize;
    let seg_cmd_size = 72usize + 80usize;
    let main_cmd_size = 24usize;
    let sizeofcmds = seg_cmd_size + main_cmd_size;
    let mut b = Vec::new();
    b.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    b.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    b.extend_from_slice(&2u32.to_le_bytes());
    b.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    b.extend_from_slice(&0x19u32.to_le_bytes());
    b.extend_from_slice(&(seg_cmd_size as u32).to_le_bytes());
    push_fixed16(&mut b, "__TEXT");
    b.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
    b.extend_from_slice(&0x1000u64.to_le_bytes()); // vmsize
    b.extend_from_slice(&0x1000u64.to_le_bytes()); // nonzero fileoff
    b.extend_from_slice(&0x1000u64.to_le_bytes()); // filesize
    b.extend_from_slice(&5u32.to_le_bytes());
    b.extend_from_slice(&5u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    push_fixed16(&mut b, "__text");
    push_fixed16(&mut b, "__TEXT");
    b.extend_from_slice(&0x1_0000_0400u64.to_le_bytes());
    b.extend_from_slice(&4u64.to_le_bytes());
    b.extend_from_slice(&0x1400u32.to_le_bytes());
    b.extend_from_slice(&2u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0x8000_0400u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    b.extend_from_slice(&0x8000_0028u32.to_le_bytes());
    b.extend_from_slice(&(main_cmd_size as u32).to_le_bytes());
    b.extend_from_slice(&0x1400u64.to_le_bytes()); // entryoff = fileoff + 0x400
    b.extend_from_slice(&0u64.to_le_bytes());
    assert_eq!(b.len(), header_size + sizeofcmds);
    b.resize(0x1400, 0);
    b.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());

    let obj = load(&b, &LoadOptions::default()).expect("load nonzero __TEXT.fileoff");
    assert_eq!(obj.entry, Some(Addr(0x1_0000_0400)));
}

#[test]
fn arm64_consecutive_addend_same_addr_counts_dropped_unresolved() {
    let mut text = Vec::new();
    text.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // 0x0: ret (_callee)
    text.extend_from_slice(&0xd503_201fu32.to_le_bytes()); // 0x4: nop
    text.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // 0x8: bl +0
    let data = build_arm64_reloc_object(
        &text,
        &[
            (0x08, 8, false, 2, false, 10), // dropped first addend at same addr
            (0x08, 4, false, 2, false, 10), // second addend applied
            (0x08, 1, true, 2, true, 2),
        ],
        0,
    );
    let obj = load(&data, &LoadOptions::default()).expect("load consecutive addend");
    assert_eq!(bl_target(&obj, 0x1_0000_0008), 0x1_0000_0004);
    assert_eq!(
        obj.metadata
            .get("macho.relocations.applied")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        obj.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("1")
    );
}

#[test]
fn x86_64_branch_reloc_checks_opcode() {
    // Non-branch nops must stay untouched.
    let nops = [0x90u8; 5];
    let bad = build_multisection_object(
        0x0100_0007,
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            addr: 0x0,
            size_override: None,
            align: 0,
            flags: 0x8000_0400,
            body: &nops,
            relocs: &[
                (0x1, 0, true, 2, true, 2),
                (0x0, 0, true, 2, true, 2), // rel_off == 0 has no preceding opcode
            ],
            extra_nreloc: 0,
            reloff_override: None,
        }],
        &[SynthSym {
            name: "_target",
            ntype: 0x0f,
            nsect: 1,
            nvalue: 0x0,
        }],
    );
    let obj = load(&bad, &LoadOptions::default()).expect("load x86_64 non-call");
    assert_eq!(obj.memory.slice(Addr(0x1_0000_0000), 5), Some(&nops[..]));
    assert_eq!(obj.metadata.get("macho.relocations.applied"), None);
    assert_eq!(
        obj.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("2")
    );

    // Valid jmp (0xe9) and je (0x0f 0x84) rel32 patch cleanly.
    let sec1 = [
        0xe9u8, 0x00, 0x00, 0x00, 0x00, // 0x0: jmp _target (rel_off=1)
        0x0f, 0x84, 0x00, 0x00, 0x00, 0x00, // 0x5: je _target (rel_off=7)
        0x90,
    ];
    let sec2 = [0xc3u8, 0x90, 0x90, 0x90]; // 0xc: ret (_target)
    let ok = build_multisection_object(
        0x0100_0007,
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0x0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: &sec1,
                relocs: &[(0x1, 0, true, 2, true, 2), (0x7, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__text2",
                addr: 0xc,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: &sec2,
                relocs: &[],
                extra_nreloc: 0,
                reloff_override: None,
            },
        ],
        &[SynthSym {
            name: "_target",
            ntype: 0x0f,
            nsect: 2,
            nvalue: 0xc,
        }],
    );
    let obj = load(&ok, &LoadOptions::default()).expect("load x86_64 jmp and jcc");
    let jmp_bytes = obj.memory.slice(Addr(0x1_0000_0000), 5).unwrap();
    let jmp_disp = i32::from_le_bytes(jmp_bytes[1..5].try_into().unwrap());
    assert_eq!((0x1_0000_0005i64 + jmp_disp as i64) as u64, 0x1_0000_000c);
    let je_bytes = obj.memory.slice(Addr(0x1_0000_0005), 6).unwrap();
    let je_disp = i32::from_le_bytes(je_bytes[2..6].try_into().unwrap());
    assert_eq!((0x1_0000_000bi64 + je_disp as i64) as u64, 0x1_0000_000c);
    assert_eq!(
        obj.metadata
            .get("macho.relocations.applied")
            .map(String::as_str),
        Some("2")
    );

    // 0x66 operand-size overrides (rel16) and 0x0f 0xe8/0xe9 (PSUBSB/PSUBSW)
    // must be rejected.
    let prefixed = [
        0x66u8, 0xe8, 0x00, 0x00, 0x00, 0x00, // 0x00: 66 e8 (rel_off=2)
        0x66, 0xe9, 0x00, 0x00, 0x00, 0x00, // 0x06: 66 e9 (rel_off=8)
        0x66, 0x0f, 0x80, 0x00, 0x00, 0x00, 0x00, // 0x0c: 66 0f 80 (rel_off=15)
        0x0f, 0xe8, 0x00, 0x90, 0x90, 0x90, // 0x13: psubsb + 3x nop (rel_off=21)
        0x0f, 0xe9, 0x00, 0x00, 0x00, 0x00, // 0x19: psubsw (rel_off=27)
    ];
    let bad_prefixed = build_multisection_object(
        0x0100_0007,
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            addr: 0x0,
            size_override: None,
            align: 0,
            flags: 0x8000_0400,
            body: &prefixed,
            relocs: &[
                (2, 0, true, 2, true, 2),
                (8, 0, true, 2, true, 2),
                (15, 0, true, 2, true, 2),
                (21, 0, true, 2, true, 2),
                (27, 0, true, 2, true, 2),
            ],
            extra_nreloc: 0,
            reloff_override: None,
        }],
        &[SynthSym {
            name: "_target",
            ntype: 0x0f,
            nsect: 1,
            nvalue: 0x0,
        }],
    );
    let obj = load(&bad_prefixed, &LoadOptions::default()).expect("load prefixed x86_64");
    assert_eq!(
        obj.memory.slice(Addr(0x1_0000_0000), prefixed.len() as u64),
        Some(&prefixed[..])
    );
    assert_eq!(obj.metadata.get("macho.relocations.applied"), None);
    assert_eq!(
        obj.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("5")
    );
}

#[test]
fn truncated_first_lc_segment_preserves_later_nsect_indices() {
    let header_size = 32usize;
    let seg1_cmd_size = 72usize + 80usize; // claims nsects=2, only carries 1 section
    let seg2_cmd_size = 72usize + 80usize;
    let sym_cmd_size = 24usize;
    let sizeofcmds = seg1_cmd_size + seg2_cmd_size + sym_cmd_size;
    let sec2_off = header_size + sizeofcmds;
    let mut sec2 = Vec::new();
    sec2.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret (_in_seg2)
    sec2.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // bl _in_seg2
    let reloff = sec2_off + sec2.len();
    let symoff = reloff + 8;
    let strings = b"\0_in_seg2\0";
    let stroff = symoff + 16;

    let mut b = Vec::new();
    b.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    b.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes()); // MH_OBJECT
    b.extend_from_slice(&3u32.to_le_bytes()); // ncmds
    b.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    // Segment 1: declares nsects=2, body only holds 1 section header (slot 2 truncated).
    b.extend_from_slice(&0x19u32.to_le_bytes());
    b.extend_from_slice(&(seg1_cmd_size as u32).to_le_bytes());
    push_fixed16(&mut b, "__SEG1");
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&7u32.to_le_bytes());
    b.extend_from_slice(&5u32.to_le_bytes());
    b.extend_from_slice(&2u32.to_le_bytes()); // truncated!
    b.extend_from_slice(&0u32.to_le_bytes());
    push_fixed16(&mut b, "__empty");
    push_fixed16(&mut b, "__SEG1");
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    // Segment 2: holds slot 3 (__text2).
    b.extend_from_slice(&0x19u32.to_le_bytes());
    b.extend_from_slice(&(seg2_cmd_size as u32).to_le_bytes());
    push_fixed16(&mut b, "__SEG2");
    b.extend_from_slice(&0x10u64.to_le_bytes());
    b.extend_from_slice(&(sec2.len() as u64).to_le_bytes());
    b.extend_from_slice(&(sec2_off as u64).to_le_bytes());
    b.extend_from_slice(&(sec2.len() as u64).to_le_bytes());
    b.extend_from_slice(&7u32.to_le_bytes());
    b.extend_from_slice(&5u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    push_fixed16(&mut b, "__text2");
    push_fixed16(&mut b, "__SEG2");
    b.extend_from_slice(&0x10u64.to_le_bytes());
    b.extend_from_slice(&(sec2.len() as u64).to_le_bytes());
    b.extend_from_slice(&(sec2_off as u32).to_le_bytes());
    b.extend_from_slice(&2u32.to_le_bytes());
    b.extend_from_slice(&(reloff as u32).to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&0x8000_0400u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    b.extend_from_slice(&0x02u32.to_le_bytes());
    b.extend_from_slice(&(sym_cmd_size as u32).to_le_bytes());
    b.extend_from_slice(&(symoff as u32).to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&(stroff as u32).to_le_bytes());
    b.extend_from_slice(&(strings.len() as u32).to_le_bytes());

    assert_eq!(b.len(), sec2_off);
    b.extend_from_slice(&sec2);
    push_reloc(&mut b, 0x4, 0, true, 2, true, 2);
    push_nlist64(&mut b, 1, 0x0f, 3, 0x10);
    b.extend_from_slice(strings);

    let obj = load(&b, &LoadOptions::default()).expect("load truncated seg1");
    assert!(
        obj.warnings
            .iter()
            .any(|w| w.contains("section table is truncated")),
        "warnings={:?}",
        obj.warnings
    );
    assert_eq!(
        obj.symbols
            .iter()
            .find(|s| s.name == "in_seg2")
            .unwrap()
            .addr,
        Addr(0x1_0000_0000)
    );
    assert_eq!(bl_target(&obj, 0x1_0000_0004), 0x1_0000_0000);
}

#[test]
fn truncated_many_lc_segments_do_not_amplify_memory() {
    let build_trunc_segs = |count: u32| -> Vec<u8> {
        let seg_size = 72u32;
        let mut b = Vec::with_capacity(32 + (count as usize) * (seg_size as usize));
        b.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        b.extend_from_slice(&0x0100_000cu32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes()); // MH_OBJECT
        b.extend_from_slice(&count.to_le_bytes());
        b.extend_from_slice(&(count * seg_size).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        for _ in 0..count {
            b.extend_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
            b.extend_from_slice(&seg_size.to_le_bytes());
            push_fixed16(&mut b, "__DOS");
            b.extend_from_slice(&0u64.to_le_bytes()); // vmaddr
            b.extend_from_slice(&0u64.to_le_bytes()); // vmsize
            b.extend_from_slice(&0u64.to_le_bytes()); // fileoff
            b.extend_from_slice(&0u64.to_le_bytes()); // filesize
            b.extend_from_slice(&0u32.to_le_bytes()); // maxprot
            b.extend_from_slice(&0u32.to_le_bytes()); // initprot
            b.extend_from_slice(&65_536u32.to_le_bytes()); // nsects = caps.sections
            b.extend_from_slice(&0u32.to_le_bytes()); // flags
        }
        b
    };

    // 200 truncated segments claiming 65,536 sections each must trip the
    // cumulative section cap instead of allocating ~400 MiB.
    let err = load(&build_trunc_segs(200), &LoadOptions::default()).unwrap_err();
    assert!(
        matches!(
            err,
            Error::CapExceeded {
                what: "sections",
                requested: 131_072,
                limit: 65_536,
            }
        ),
        "unexpected error: {err:?}"
    );

    // A single truncated segment at the exact cap succeeds sparsely.
    let obj = load(&build_trunc_segs(1), &LoadOptions::default()).expect("single truncated seg");
    assert!(obj.sections.is_empty());
    assert!(
        obj.warnings
            .iter()
            .any(|w| w.contains("section table is truncated")),
        "warnings={:?}",
        obj.warnings
    );
}

#[test]
fn reloc_table_rejects_overlaps_and_in_table_reads() {
    let mut sec1 = Vec::new();
    sec1.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // 0x0: bl +0
    sec1.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // 0x4: ret (_callee)
    let sec2 = 0x9400_0000u32.to_le_bytes(); // 0x8: bl +0
    let data_base = 32u32 + 72 + 160 + 24; // 288

    // Helper: craft raw two-section MH_OBJECT with custom reloffs/nrelocs/file bytes.
    let build_raw = |r0: (u32, u32), r1: (u32, u32), rel_bytes: &[u8]| -> Vec<u8> {
        let symoff = data_base as usize + sec1.len() + sec2.len() + rel_bytes.len();
        let stroff = symoff + 16;
        let mut b = build_multisection_object(
            0x0100_000c,
            &[
                SynthSection {
                    seg: "__TEXT",
                    sect: "__text",
                    addr: 0x0,
                    size_override: None,
                    align: 2,
                    flags: 0x8000_0400,
                    body: &sec1,
                    relocs: &[],
                    extra_nreloc: r0.1,
                    reloff_override: Some(r0.0),
                },
                SynthSection {
                    seg: "__TEXT",
                    sect: "__mycode",
                    addr: 0x8,
                    size_override: None,
                    align: 2,
                    flags: 0x8000_0400,
                    body: &sec2,
                    relocs: &[],
                    extra_nreloc: r1.1,
                    reloff_override: Some(r1.0),
                },
            ],
            &[SynthSym {
                name: "_callee",
                ntype: 0x0f,
                nsect: 1,
                nvalue: 0x4,
            }],
        );
        // Splice custom reloc bytes before symtab and patch LC_SYMTAB offsets.
        let sym_tail = b.split_off(data_base as usize + sec1.len() + sec2.len());
        b.extend_from_slice(rel_bytes);
        b.extend_from_slice(&sym_tail);
        let sym_cmd = 32usize + 72 + 160;
        b[sym_cmd + 8..sym_cmd + 12].copy_from_slice(&(symoff as u32).to_le_bytes());
        b[sym_cmd + 16..sym_cmd + 20].copy_from_slice(&(stroff as u32).to_le_bytes());
        b
    };

    // 1. Misaligned partial overlap: X (n=1) vs X+4 (n=1).
    let mut mis = Vec::new();
    push_reloc(&mut mis, 0, 0, true, 2, true, 2);
    mis.extend_from_slice(&[0u8; 4]);
    let obj = load(
        &build_raw((data_base + 12, 1), (data_base + 16, 1), &mis),
        &LoadOptions::default(),
    )
    .expect("misaligned overlap");
    assert_eq!(obj.metadata.get("macho.relocations.applied"), None);
    assert_eq!(
        obj.warnings
            .iter()
            .filter(|w| w.contains("overlaps"))
            .count(),
        2,
        "warnings={:?}",
        obj.warnings
    );

    // 2. Aligned interior overlap (forward and reversed): X (n=2) vs X+8 (n=1).
    let mut ali = Vec::new();
    push_reloc(&mut ali, 0, 0, true, 2, true, 2);
    push_reloc(&mut ali, 0, 0, true, 2, true, 2);
    for (r0, r1) in [
        ((data_base + 12, 2), (data_base + 20, 1)),
        ((data_base + 20, 1), (data_base + 12, 2)),
    ] {
        let obj = load(&build_raw(r0, r1, &ali), &LoadOptions::default()).expect("aligned overlap");
        assert_eq!(obj.metadata.get("macho.relocations.applied"), None);
        assert_eq!(bl_target(&obj, 0x1_0000_0000), 0x1_0000_0000);
        assert_eq!(bl_target(&obj, 0x1_0000_0008), 0x1_0000_0008);
        assert_eq!(
            obj.warnings
                .iter()
                .filter(|w| w.contains("overlaps"))
                .count(),
            2,
            "r0={r0:?} r1={r1:?} warnings={:?}",
            obj.warnings
        );
    }

    // 3. reloff strictly inside symtab, strtab, own code bytes, and Mach-O header.
    let mut fake_rel = Vec::new();
    push_reloc(&mut fake_rel, 0, 0, true, 2, true, 2);
    let base_obj = build_raw((0, 0), (0, 0), &[]);
    let sym_cmd = 32usize + 72 + 160;
    let symoff = u32::from_le_bytes(base_obj[sym_cmd + 8..sym_cmd + 12].try_into().unwrap());
    let stroff = u32::from_le_bytes(base_obj[sym_cmd + 16..sym_cmd + 20].try_into().unwrap());
    let cases = [
        ("sym", symoff + 20, "overlaps symbol table"),
        ("str", stroff + 2, "overlaps string table"),
        ("code", data_base + 4, "overlaps section __TEXT,__text data"),
        ("hdr", 16, "overlaps Mach-O header/load commands"),
    ];
    for (kind, bad_reloff, needle) in cases {
        let mut img = build_raw((bad_reloff, 1), (0, 0), &[]);
        match kind {
            "str" => {
                // Ensure strtab is big enough that bad_reloff sits strictly inside it
                // and holds valid-looking reloc bytes.
                let old_len = img.len();
                img.resize(old_len + 16, b'A');
                let off = bad_reloff as usize;
                img[off..off + 8].copy_from_slice(&fake_rel);
                let new_strsize = (img.len() as u32) - stroff;
                img[sym_cmd + 20..sym_cmd + 24].copy_from_slice(&new_strsize.to_le_bytes());
            }
            "sym" => {
                // Grow symtab with a fake 2nd symbol slot holding valid-looking reloc bytes
                // while keeping symbol 0 (_callee) intact.
                let pos = stroff as usize;
                let tail = img.split_off(pos);
                img.extend_from_slice(&[0u8; 16]);
                img.extend_from_slice(&tail);
                let off = bad_reloff as usize;
                img[off..off + 8].copy_from_slice(&fake_rel);
                img[sym_cmd + 12..sym_cmd + 16].copy_from_slice(&2u32.to_le_bytes());
                img[sym_cmd + 16..sym_cmd + 20].copy_from_slice(&(stroff + 16).to_le_bytes());
            }
            _ => {}
        }
        let obj = load(&img, &LoadOptions::default()).expect("in-table reloff");
        assert_eq!(
            obj.metadata.get("macho.relocations.applied"),
            None,
            "needle={needle} meta={:?}",
            obj.metadata
        );
        assert!(
            obj.warnings.iter().any(|w| w.contains(needle)),
            "needle={needle} warnings={:?}",
            obj.warnings
        );
    }
}

#[test]
fn reloc_section_end_label_allows_negative_addend_without_function_hint() {
    let data_sec = 0x1122_3344u32.to_le_bytes(); // __DATA,__data at 0x0..0x4
    let exec_sec0 = 0xd65f_03c0u32.to_le_bytes(); // __TEXT,__first at 0x4..0x8 (ret)
    let exec_sec1 = 0x9400_0000u32.to_le_bytes(); // __TEXT,__text at 0x8..0xc (bl _sec0_end - 4)
    let data = build_multisection_object(
        0x0100_000c,
        &[
            SynthSection {
                seg: "__DATA",
                sect: "__data",
                addr: 0x0,
                size_override: None,
                align: 2,
                flags: 0x0, // non-exec
                body: &data_sec,
                relocs: &[],
                extra_nreloc: 0,
                reloff_override: None,
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__first",
                addr: 0x4,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &exec_sec0,
                relocs: &[],
                extra_nreloc: 0,
                reloff_override: None,
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0x8,
                size_override: None,
                align: 2,
                flags: 0x8000_0400,
                body: &exec_sec1,
                relocs: &[
                    (0x0, (-4i32 as u32) & 0x00ff_ffff, false, 2, false, 10), // ADDEND -4
                    (0x0, 1, true, 2, true, 2),                               // BRANCH26 _sec0_end
                ],
                extra_nreloc: 0,
                reloff_override: None,
            },
        ],
        &[
            SynthSym {
                name: "_data_end_lbl",
                ntype: 0x0f,
                nsect: 1,
                nvalue: 0x4, // one past __data, coincides with __first start
            },
            SynthSym {
                name: "_sec0_end",
                ntype: 0x0f,
                nsect: 2,
                nvalue: 0x8, // one past __first (0x4 + 4), coincides with __text start
            },
            SynthSym {
                name: "_real_fn",
                ntype: 0x0f,
                nsect: 2,
                nvalue: 0x4,
            },
        ],
    );
    let obj = load(&data, &LoadOptions::default()).expect("load end_lbl addend");
    for name in ["data_end_lbl", "sec0_end"] {
        let s = obj.symbols.iter().find(|s| s.name == name).unwrap();
        assert_eq!(s.kind, SymbolKind::Object, "{name} became {:?}", s.kind);
        assert!(
            !obj.function_hints
                .iter()
                .any(|h| h.name.as_deref() == Some(name)),
            "{name} poisoned function_hints: {:?}",
            obj.function_hints
        );
        assert!(
            !obj.exports.iter().any(|e| e.name == name),
            "{name} poisoned exports: {:?}",
            obj.exports
        );
    }
    assert!(
        obj.function_hints
            .iter()
            .any(|h| h.name.as_deref() == Some("real_fn") && h.addr == Addr(0x1_0000_0004)),
        "real_fn missing from function_hints: {:?}",
        obj.function_hints
    );
    // `bl _sec0_end - 4` must still resolve to 0x1_0000_0008 - 4 = 0x1_0000_0004.
    assert_eq!(bl_target(&obj, 0x1_0000_0008), 0x1_0000_0004);
}

#[test]
fn x86_64_branch_relocs_follow_instruction_boundaries_and_reject_multiprefix_66() {
    // Valid calls/branches whose preceding instruction ends in an immediate byte
    // `0x66` or `0x0f` must still patch cleanly (real clang output regression).
    let valid_cases: &[(&str, &[u8], u32, u64)] = &[
        (
            "push_imm66_call",
            &[0x6a, 0x66, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x58, 0xc3],
            3,
            7,
        ),
        (
            "push_imm0f_call",
            &[0x6a, 0x0f, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x58, 0xc3],
            3,
            7,
        ),
        (
            "push_imm66_jo",
            &[0x6a, 0x66, 0x0f, 0x80, 0x00, 0x00, 0x00, 0x00, 0x58, 0xc3],
            4,
            8,
        ),
        (
            "add_imm66_call",
            &[0x48, 0x83, 0xc7, 0x66, 0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3],
            5,
            9,
        ),
        (
            "mov_imm32_66_call",
            &[
                0xb8, 0x00, 0x00, 0x00, 0x66, 0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3,
            ],
            6,
            10,
        ),
        (
            "movabs_imm64_66_call",
            &[
                0x48, 0xb8, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0xe8, 0x00, 0x00, 0x00,
                0x00, 0xc3,
            ],
            11,
            15,
        ),
        (
            "nop66_call",
            &[0x66, 0x90, 0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3],
            3,
            7,
        ),
        (
            "addr32_call",
            &[0x67, 0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3],
            2,
            6,
        ),
        (
            "rep_call",
            &[0xf3, 0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3],
            2,
            6,
        ),
        (
            "rex_w_call",
            &[0x48, 0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3],
            2,
            6,
        ),
    ];
    for &(label, code, rel_off, insn_end) in valid_cases {
        let target_off = code.len() as u64;
        let mut body = code.to_vec();
        body.push(0xc3); // _target: retq
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0x0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: &body,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: target_off,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        let patched = obj
            .memory
            .slice(Addr(0x1_0000_0000 + rel_off as u64), 4)
            .unwrap();
        let disp = i32::from_le_bytes(patched.try_into().unwrap());
        let resolved = ((0x1_0000_0000 + insn_end) as i64 + disp as i64) as u64;
        assert_eq!(resolved, 0x1_0000_0000 + target_off, "{label} target");
        assert_eq!(
            obj.metadata
                .get("macho.relocations.applied")
                .map(String::as_str),
            Some("1"),
            "{label} applied"
        );
        assert_eq!(
            obj.metadata.get("macho.relocations.unresolved"),
            None,
            "{label} unresolved"
        );
    }

    // Any multi-prefix sequence carrying 0x66 (before segment/addrsize/rep/REX
    // prefixes and call/jmp/jcc) plus standalone psubsb/psubsw must be rejected.
    let reject_cases: &[(&str, &[u8], u32)] = &[
        ("66_2e_e8", &[0x66, 0x2e, 0xe8, 0, 0, 0, 0], 3),
        ("66_67_e8", &[0x66, 0x67, 0xe8, 0, 0, 0, 0], 3),
        ("66_f2_e8", &[0x66, 0xf2, 0xe8, 0, 0, 0, 0], 3),
        ("66_f3_e8", &[0x66, 0xf3, 0xe8, 0, 0, 0, 0], 3),
        ("66_48_e8", &[0x66, 0x48, 0xe8, 0, 0, 0, 0], 3),
        ("66_40_e8", &[0x66, 0x40, 0xe8, 0, 0, 0, 0], 3),
        ("66_2e_3e_e8", &[0x66, 0x2e, 0x3e, 0xe8, 0, 0, 0, 0], 4),
        ("66_2e_0f_80", &[0x66, 0x2e, 0x0f, 0x80, 0, 0, 0, 0], 4),
        ("66_67_0f_80", &[0x66, 0x67, 0x0f, 0x80, 0, 0, 0, 0], 4),
        ("66_48_0f_80", &[0x66, 0x48, 0x0f, 0x80, 0, 0, 0, 0], 4),
        ("66_3e_0f_80", &[0x66, 0x3e, 0x0f, 0x80, 0, 0, 0, 0], 4),
        ("66_f3_0f_80", &[0x66, 0xf3, 0x0f, 0x80, 0, 0, 0, 0], 4),
        ("psubsb_at_0", &[0x0f, 0xe8, 0x00, 0x00, 0x00, 0x00], 2),
        ("psubsw_at_0", &[0x0f, 0xe9, 0x00, 0x00, 0x00, 0x00], 2),
    ];
    for &(label, code, rel_off) in reject_cases {
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0x0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: code,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: 0x0,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            obj.memory.slice(Addr(0x1_0000_0000), code.len() as u64),
            Some(code),
            "{label} bytes mutated"
        );
        assert_eq!(
            obj.metadata.get("macho.relocations.applied"),
            None,
            "{label} applied"
        );
        assert_eq!(
            obj.metadata
                .get("macho.relocations.unresolved")
                .map(String::as_str),
            Some("1"),
            "{label} unresolved"
        );
    }
}

#[test]
fn non_relocatable_macho_rejects_nsect_zero_and_oob() {
    for (label, filetype) in [("exe", 2u32), ("dylib", 6u32)] {
        let header_size = 32usize;
        let seg_cmd_size = 72usize + 80usize;
        let sym_cmd_size = 24usize;
        let sizeofcmds = seg_cmd_size + sym_cmd_size;
        let text_off = header_size + sizeofcmds;
        let text_body = 0xd65f_03c0u32.to_le_bytes();
        let symoff = text_off + text_body.len();
        let mut strtab = vec![0u8];
        let bad0_name = format!("_bad0_{label}");
        let bad9_name = format!("_bad9_{label}");
        let good_name = format!("_good_{label}");
        let mut strx = Vec::new();
        for name in [&bad0_name, &bad9_name, &good_name] {
            strx.push(strtab.len() as u32);
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
        }
        let stroff = symoff + 3 * 16;

        let mut b = Vec::new();
        b.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        b.extend_from_slice(&0x0100_000cu32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&filetype.to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());

        b.extend_from_slice(&0x19u32.to_le_bytes());
        b.extend_from_slice(&(seg_cmd_size as u32).to_le_bytes());
        push_fixed16(&mut b, "__TEXT");
        b.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
        b.extend_from_slice(&0x1000u64.to_le_bytes());
        b.extend_from_slice(&(text_off as u64).to_le_bytes());
        b.extend_from_slice(&(text_body.len() as u64).to_le_bytes());
        b.extend_from_slice(&5u32.to_le_bytes());
        b.extend_from_slice(&5u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());

        push_fixed16(&mut b, "__text");
        push_fixed16(&mut b, "__TEXT");
        b.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
        b.extend_from_slice(&(text_body.len() as u64).to_le_bytes());
        b.extend_from_slice(&(text_off as u32).to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0x8000_0400u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());

        b.extend_from_slice(&0x2u32.to_le_bytes());
        b.extend_from_slice(&(sym_cmd_size as u32).to_le_bytes());
        b.extend_from_slice(&(symoff as u32).to_le_bytes());
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&(stroff as u32).to_le_bytes());
        b.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

        b.extend_from_slice(&text_body);
        push_nlist64(&mut b, strx[0], 0x0f, 0, 0x1_0000_0000); // NO_SECT
        push_nlist64(&mut b, strx[1], 0x0f, 9, 0x1_0000_0000); // out of range
        push_nlist64(&mut b, strx[2], 0x0f, 1, 0x1_0000_0000); // valid
        b.extend_from_slice(&strtab);

        let obj = load(&b, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        for (bad_short, bad_nsect) in [
            (format!("bad0_{label}"), 0u8),
            (format!("bad9_{label}"), 9u8),
        ] {
            let s = obj.symbols.iter().find(|s| s.name == bad_short).unwrap();
            assert_eq!(s.addr, Addr::ZERO, "{bad_short}");
            assert_eq!(s.kind, SymbolKind::Object, "{bad_short}");
            assert!(
                !obj.exports.iter().any(|e| e.name == bad_short),
                "{bad_short} in exports: {:?}",
                obj.exports
            );
            assert!(
                !obj.function_hints
                    .iter()
                    .any(|h| h.name.as_deref() == Some(bad_short.as_str())),
                "{bad_short} in hints: {:?}",
                obj.function_hints
            );
            assert!(
                obj.warnings.iter().any(|w| {
                    w.contains(&bad_short) && w.contains(&format!("outside section {bad_nsect}"))
                }),
                "missing warning for {bad_short}: {:?}",
                obj.warnings
            );
        }
        let good_short = format!("good_{label}");
        assert!(obj.exports.iter().any(|e| e.name == good_short));
        assert!(
            obj.function_hints.iter().any(|h| {
                h.name.as_deref() == Some(good_short.as_str()) && h.addr == Addr(0x1_0000_0000)
            }),
            "good missing or shadowed: {:?}",
            obj.function_hints
        );
    }
}

#[test]
fn many_sections_with_distinct_reloffs_stay_near_linear() {
    let n: usize = 10_000;
    let header_size = 32usize;
    let seg_cmd_size = 72usize + n * 80usize;
    let sym_cmd_size = 24usize;
    let sizeofcmds = seg_cmd_size + sym_cmd_size;
    let data_base = header_size + sizeofcmds;
    let rel_base = data_base + n * 4;
    let symoff = rel_base + n * 8;
    let strtab = b"\0_callee\0";
    let stroff = symoff + 16;

    let mut b = Vec::with_capacity(stroff + strtab.len());
    b.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    b.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes()); // MH_OBJECT
    b.extend_from_slice(&2u32.to_le_bytes());
    b.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    b.extend_from_slice(&0x19u32.to_le_bytes());
    b.extend_from_slice(&(seg_cmd_size as u32).to_le_bytes());
    push_fixed16(&mut b, "__TEXT");
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&((n * 4) as u64).to_le_bytes());
    b.extend_from_slice(&(data_base as u64).to_le_bytes());
    b.extend_from_slice(&((n * 4) as u64).to_le_bytes());
    b.extend_from_slice(&7u32.to_le_bytes());
    b.extend_from_slice(&7u32.to_le_bytes());
    b.extend_from_slice(&(n as u32).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    for i in 0..n {
        push_fixed16(&mut b, "__text");
        push_fixed16(&mut b, "__TEXT");
        b.extend_from_slice(&((i * 4) as u64).to_le_bytes());
        b.extend_from_slice(&4u64.to_le_bytes());
        b.extend_from_slice(&((data_base + i * 4) as u32).to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&((rel_base + i * 8) as u32).to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&0x8000_0400u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
    }

    b.extend_from_slice(&0x2u32.to_le_bytes());
    b.extend_from_slice(&(sym_cmd_size as u32).to_le_bytes());
    b.extend_from_slice(&(symoff as u32).to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&(stroff as u32).to_le_bytes());
    b.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

    for _ in 0..n {
        b.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // bl +0
    }
    for _ in 0..n {
        // r_address=0, r_symbolnum=0, r_pcrel=1, r_length=2, r_extern=1, r_type=2
        b.extend_from_slice(&0u32.to_le_bytes());
        let info = (1u32 << 24) | (2u32 << 25) | (1u32 << 27) | (2u32 << 28);
        b.extend_from_slice(&info.to_le_bytes());
    }
    push_nlist64(&mut b, 1, 0x0f, 1, 0);
    b.extend_from_slice(strtab);

    let start = std::time::Instant::now();
    let obj = load(&b, &LoadOptions::default()).expect("load 10k-section MH_OBJECT");
    let elapsed = start.elapsed();
    assert_eq!(
        obj.metadata
            .get("macho.relocations.applied")
            .map(String::as_str),
        Some("10000")
    );
    assert!(obj.warnings.is_empty(), "warnings={:?}", obj.warnings);
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "10k-section reloc pass took {elapsed:?} (expected sub-500ms, not O(S^2))"
    );
}

#[test]
fn x86_64_pre_vex_evex_legacy_prefixes_and_rejects() {
    // Valid segment override (`0x64` FS, `0x65` GS) and address-size (`0x67`)
    // prefixes before VEX2 (`0xc5`), VEX3 (`0xc4`), and EVEX (`0x62`).
    let valid_cases: &[(&str, &[u8], u32)] = &[
        (
            "67_vex2",
            &[0x67, 0xc5, 0xf9, 0x6f, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "64_vex2",
            &[
                0x64, 0xc5, 0xf9, 0x6f, 0x04, 0x25, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            11,
        ),
        (
            "65_vex2",
            &[0x65, 0xc5, 0xf9, 0x6f, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "67_vex3",
            &[0x67, 0xc4, 0xe2, 0x7d, 0x58, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        (
            "64_vex3",
            &[
                0x64, 0xc4, 0xe2, 0x7d, 0x58, 0x04, 0x25, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            12,
        ),
        (
            "65_vex3",
            &[0x65, 0xc4, 0xe2, 0x7d, 0x58, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        (
            "67_evex",
            &[
                0x67, 0x62, 0xf1, 0x7c, 0x48, 0x28, 0x00, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            8,
        ),
        (
            "64_evex",
            &[
                0x64, 0x62, 0xf1, 0x7c, 0x48, 0x28, 0x04, 0x25, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            13,
        ),
        (
            "65_evex",
            &[
                0x65, 0x62, 0xf1, 0x7c, 0x48, 0x28, 0x00, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            8,
        ),
        (
            "64_67_vex2",
            &[0x64, 0x67, 0xc5, 0xf9, 0x6f, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        (
            // Exact 15-byte VEX2 instruction: 11x 0x67 + 4-byte vmovdqa (%eax), %xmm0
            "exact_15b_vex2",
            &[
                0x67, 0x67, 0x67, 0x67, 0x67, 0x67, 0x67, 0x67, 0x67, 0x67, 0x67, 0xc5, 0xf9, 0x6f,
                0x00, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            16,
        ),
    ];
    for &(label, code, rel_off) in valid_cases {
        let mut body = code.to_vec();
        let target_off = body.len() as u64;
        body.push(0xc3);
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: &body,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: target_off,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            obj.metadata
                .get("macho.relocations.applied")
                .map(String::as_str),
            Some("1"),
            "{label}: applied != 1, meta={:?}",
            obj.metadata
        );
        assert_eq!(
            obj.metadata.get("macho.relocations.unresolved"),
            None,
            "{label}: unexpected unresolved, meta={:?}",
            obj.metadata
        );
        assert_eq!(
            x86_call_target(&obj, 0x1_0000_0000 + (rel_off - 1) as u64),
            0x1_0000_0000 + target_off,
            "{label}: wrong call target"
        );
    }

    // Forbidden prefixes before VEX/EVEX, overlong 16-byte VEX2, EVEX 0x77,
    // EVEX P0[3] != 0, and 64-bit invalid 0xce (INTO) must all be rejected.
    let reject_cases: &[(&str, &[u8], u32)] = &[
        (
            "66_vex2",
            &[0x66, 0xc5, 0xf9, 0x6f, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "f2_vex2",
            &[0xf2, 0xc5, 0xf9, 0x6f, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "f3_vex3",
            &[0xf3, 0xc4, 0xe2, 0x7d, 0x58, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        (
            "f0_evex",
            &[
                0xf0, 0x62, 0xf1, 0x7c, 0x48, 0x28, 0x00, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            8,
        ),
        (
            "rex_vex2",
            &[0x48, 0xc5, 0xf9, 0x6f, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "rex_evex",
            &[
                0x41, 0x62, 0xf1, 0x7c, 0x48, 0x28, 0x00, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            8,
        ),
        (
            "overlong_16b_vex2",
            &[
                0x67, 0x67, 0x67, 0x67, 0x67, 0x67, 0x67, 0x67, 0x67, 0x67, 0x67, 0x67, 0xc5, 0xf9,
                0x6f, 0x00, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            17,
        ),
        (
            "evex_77",
            &[0x62, 0xf1, 0x7c, 0x48, 0x77, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "evex_p0_bit3",
            &[0x62, 0xf9, 0x7c, 0x48, 0x28, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        ("into_0xce", &[0xce, 0xe8, 0, 0, 0, 0, 0xc3], 2),
    ];
    for &(label, code, rel_off) in reject_cases {
        let mut body = code.to_vec();
        let target_off = body.len() as u64;
        body.push(0xc3);
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: &body,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: target_off,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            obj.metadata.get("macho.relocations.applied"),
            None,
            "{label}: should not apply, meta={:?}",
            obj.metadata
        );
        assert_eq!(
            obj.metadata
                .get("macho.relocations.unresolved")
                .map(String::as_str),
            Some("1"),
            "{label}: unresolved != 1, meta={:?}",
            obj.metadata
        );
    }
}

#[test]
fn non_relocatable_truncated_segment_and_section_bounds_gate_exports() {
    for (label, filetype) in [
        ("exe", 2u32),
        ("dylib", 6u32),
        ("bundle", 8u32),
        ("dsym", 10u32),
    ] {
        let header_size = 32usize;
        let seg_cmd_size = 72usize + 80usize; // only 1 section header present
        let sym_cmd_size = 24usize;
        let sizeofcmds = seg_cmd_size + sym_cmd_size;
        let text_off = header_size + sizeofcmds;
        let text_body = [0xd65f_03c0u32.to_le_bytes(), 0xd65f_03c0u32.to_le_bytes()].concat(); // 8 bytes
        let text_addr = 0x1_0000_0328u64;
        let seg_vmaddr = 0x1_0000_0000u64;
        let symoff = text_off + text_body.len();
        let names = [
            "_ghost_nsect2",
            "_end_lbl_ext",
            "_bad_before",
            "__mh_execute_header",
            "_good_fn",
        ];
        let mut strtab = vec![0u8];
        let mut strx = Vec::new();
        for n in names {
            strx.push(strtab.len() as u32);
            strtab.extend_from_slice(n.as_bytes());
            strtab.push(0);
        }
        let stroff = symoff + names.len() * 16;

        let mut b = Vec::new();
        b.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        b.extend_from_slice(&0x0100_000cu32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&filetype.to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());

        b.extend_from_slice(&0x19u32.to_le_bytes());
        b.extend_from_slice(&(seg_cmd_size as u32).to_le_bytes());
        push_fixed16(&mut b, "__TEXT");
        b.extend_from_slice(&seg_vmaddr.to_le_bytes());
        b.extend_from_slice(&0x1000u64.to_le_bytes());
        b.extend_from_slice(&(text_off as u64).to_le_bytes());
        b.extend_from_slice(&(text_body.len() as u64).to_le_bytes());
        b.extend_from_slice(&5u32.to_le_bytes());
        b.extend_from_slice(&5u32.to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes()); // declares 2 sections, only 1 fits!
        b.extend_from_slice(&0u32.to_le_bytes());

        push_fixed16(&mut b, "__text");
        push_fixed16(&mut b, "__TEXT");
        b.extend_from_slice(&text_addr.to_le_bytes());
        b.extend_from_slice(&(text_body.len() as u64).to_le_bytes());
        b.extend_from_slice(&(text_off as u32).to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0x8000_0400u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());

        b.extend_from_slice(&0x2u32.to_le_bytes());
        b.extend_from_slice(&(sym_cmd_size as u32).to_le_bytes());
        b.extend_from_slice(&(symoff as u32).to_le_bytes());
        b.extend_from_slice(&(names.len() as u32).to_le_bytes());
        b.extend_from_slice(&(stroff as u32).to_le_bytes());
        b.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

        b.extend_from_slice(&text_body);
        push_nlist64(&mut b, strx[0], 0x0f, 2, text_addr + 4); // truncated slot 2
        push_nlist64(&mut b, strx[1], 0x0f, 1, text_addr + 8); // one past end
        push_nlist64(&mut b, strx[2], 0x0f, 1, text_addr - 4); // before section, not seg_base
        push_nlist64(&mut b, strx[3], 0x0f, 1, seg_vmaddr); // Mach-O header at __TEXT vmaddr
        push_nlist64(&mut b, strx[4], 0x0f, 1, text_addr); // valid in __text
        b.extend_from_slice(&strtab);

        let obj = load(&b, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        for bad in ["ghost_nsect2", "end_lbl_ext", "bad_before"] {
            assert!(
                !obj.exports.iter().any(|e| e.name == bad),
                "{label}: {bad} leaked into exports: {:?}",
                obj.exports
            );
            assert!(
                !obj.function_hints
                    .iter()
                    .any(|h| h.name.as_deref() == Some(bad)),
                "{label}: {bad} leaked into hints: {:?}",
                obj.function_hints
            );
        }
        assert!(
            obj.warnings
                .iter()
                .any(|w| w.contains("ghost_nsect2") && w.contains("outside section 2")),
            "{label}: missing out-of-section warning for ghost_nsect2: {:?}",
            obj.warnings
        );
        assert!(
            obj.exports.iter().any(|e| e.name == "_mh_execute_header"),
            "{label}: __mh_execute_header dropped from exports: {:?}",
            obj.exports
        );
        assert!(
            !obj.function_hints
                .iter()
                .any(|h| h.name.as_deref() == Some("_mh_execute_header")),
            "{label}: __mh_execute_header leaked into hints"
        );
        assert!(obj.exports.iter().any(|e| e.name == "good_fn"));
        assert!(
            obj.function_hints
                .iter()
                .any(|h| h.name.as_deref() == Some("good_fn") && h.addr == Addr(text_addr))
        );
    }
}

#[test]
fn x86_64_sse4a_extrq_insertq_and_vmx_boundaries() {
    // Bypass: 0xe8 is the second imm8 byte of `extrq $0xe8, $0x50, %xmm0`.
    let bypass_body = [0x66u8, 0x0f, 0x78, 0xc0, 0x50, 0xe8, 0, 0, 0, 0, 0xc3];
    let bypass = build_multisection_object(
        0x0100_0007,
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            addr: 0,
            size_override: None,
            align: 0,
            flags: 0x8000_0400,
            body: &bypass_body,
            relocs: &[(6, 0, true, 2, true, 2)],
            extra_nreloc: 0,
            reloff_override: None,
        }],
        &[SynthSym {
            name: "_target",
            ntype: 0x0f,
            nsect: 1,
            nvalue: 10,
        }],
    );
    let obj = load(&bypass, &LoadOptions::default()).expect("load sse4a bypass");
    assert_eq!(obj.metadata.get("macho.relocations.applied"), None);
    assert_eq!(
        obj.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("1")
    );

    let valid_cases: &[(&str, &[u8], u32)] = &[
        (
            "extrq_imm_call",
            &[0x66, 0x0f, 0x78, 0xc0, 0x08, 0x04, 0xe8, 0, 0, 0, 0],
            7,
        ),
        (
            "insertq_imm_call",
            &[0xf2, 0x0f, 0x78, 0xc1, 0x08, 0x04, 0xe8, 0, 0, 0, 0],
            7,
        ),
        (
            "extrq_imm5_call",
            &[0x66, 0x0f, 0x78, 0xc0, 0x05, 0x04, 0xe8, 0, 0, 0, 0],
            7,
        ),
        (
            "66_f2_insertq_imm_call",
            &[0x66, 0xf2, 0x0f, 0x78, 0xc1, 0x08, 0x04, 0xe8, 0, 0, 0, 0],
            8,
        ),
        ("vmread_reg_call", &[0x0f, 0x78, 0xc0, 0xe8, 0, 0, 0, 0], 4),
        ("vmwrite_reg_call", &[0x0f, 0x79, 0xc0, 0xe8, 0, 0, 0, 0], 4),
        (
            "extrq_reg_call",
            &[0x66, 0x0f, 0x79, 0xc1, 0xe8, 0, 0, 0, 0],
            5,
        ),
        (
            "insertq_reg_call",
            &[0xf2, 0x0f, 0x79, 0xc1, 0xe8, 0, 0, 0, 0],
            5,
        ),
    ];
    for &(label, code, rel_off) in valid_cases {
        let mut body = code.to_vec();
        let target_off = body.len() as u64;
        body.push(0xc3);
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: &body,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: target_off,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            obj.metadata
                .get("macho.relocations.applied")
                .map(String::as_str),
            Some("1"),
            "{label}: meta={:?}",
            obj.metadata
        );
        assert_eq!(
            obj.metadata.get("macho.relocations.unresolved"),
            None,
            "{label}"
        );
        assert_eq!(
            x86_call_target(&obj, 0x1_0000_0000 + (rel_off - 1) as u64),
            0x1_0000_0000 + target_off,
            "{label}"
        );
    }
}

#[test]
fn x86_64_mid_instruction_symbol_does_not_reset_cursor() {
    // 1. Crafted `_fake_mid` at byte 1 inside `pushq $0x000000e8`.
    let body1 = [0x68u8, 0xe8, 0, 0, 0, 0, 0x90, 0x90, 0xc3];
    let data1 = build_multisection_object(
        0x0100_0007,
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            addr: 0,
            size_override: None,
            align: 0,
            flags: 0x8000_0400,
            body: &body1,
            relocs: &[(2, 0, true, 2, true, 2)],
            extra_nreloc: 0,
            reloff_override: None,
        }],
        &[
            SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: 8,
            },
            SynthSym {
                name: "_fake_mid",
                ntype: 0x0e,
                nsect: 1,
                nvalue: 1,
            },
        ],
    );
    let obj1 = load(&data1, &LoadOptions::default()).expect("load mid-insn repro");
    assert_eq!(obj1.metadata.get("macho.relocations.applied"), None);
    assert_eq!(
        obj1.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("1")
    );

    // 2. Same crafted mid-instruction symbol after an early `ret`.
    let body2 = [0xc3u8, 0x68, 0xe8, 0, 0, 0, 0, 0x90, 0xc3];
    let data2 = build_multisection_object(
        0x0100_0007,
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            addr: 0,
            size_override: None,
            align: 0,
            flags: 0x8000_0400,
            body: &body2,
            relocs: &[(3, 0, true, 2, true, 2)],
            extra_nreloc: 0,
            reloff_override: None,
        }],
        &[
            SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: 8,
            },
            SynthSym {
                name: "_fake_mid",
                ntype: 0x0e,
                nsect: 1,
                nvalue: 2,
            },
        ],
    );
    let obj2 = load(&data2, &LoadOptions::default()).expect("load ret + mid-insn repro");
    assert_eq!(obj2.metadata.get("macho.relocations.applied"), None);
    assert_eq!(
        obj2.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("1")
    );

    // 3. Recovery after genuinely invalid bytes (`0x06`) at the next symbol boundary still works,
    //    while mid-instruction `_fake_mid` at byte 1 is still rejected.
    let body3 = [0x68u8, 0xe8, 0, 0, 0, 0x06, 0xe8, 0, 0, 0, 0, 0xc3];
    let data3 = build_multisection_object(
        0x0100_0007,
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            addr: 0,
            size_override: None,
            align: 0,
            flags: 0x8000_0400,
            body: &body3,
            relocs: &[
                (2, 0, true, 2, true, 2), // rejected inside pushq
                (7, 0, true, 2, true, 2), // accepted at _real_fn after invalid 0x06
            ],
            extra_nreloc: 0,
            reloff_override: None,
        }],
        &[
            SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: 11,
            },
            SynthSym {
                name: "_fake_mid",
                ntype: 0x0e,
                nsect: 1,
                nvalue: 1,
            },
            SynthSym {
                name: "_real_fn",
                ntype: 0x0e,
                nsect: 1,
                nvalue: 6,
            },
        ],
    );
    let obj3 = load(&data3, &LoadOptions::default()).expect("load recovery repro");
    assert_eq!(
        obj3.metadata
            .get("macho.relocations.applied")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        obj3.metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(x86_call_target(&obj3, 0x1_0000_0006), 0x1_0000_000b);
}

#[test]
fn duplicate_branch_reloc_r_address_rejected_and_warned() {
    // ARM64: two ARM64_RELOC_BRANCH26 at r_address = 0.
    let arm_body = [0x9400_0000u32.to_le_bytes(), 0xd65f_03c0u32.to_le_bytes()].concat();
    let arm = build_multisection_object(
        0x0100_000c,
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            addr: 0,
            size_override: None,
            align: 2,
            flags: 0x8000_0400,
            body: &arm_body,
            relocs: &[(0, 0, true, 2, true, 2), (0, 0, true, 2, true, 2)],
            extra_nreloc: 0,
            reloff_override: None,
        }],
        &[SynthSym {
            name: "_target",
            ntype: 0x0f,
            nsect: 1,
            nvalue: 4,
        }],
    );
    let arm_obj = load(&arm, &LoadOptions::default()).expect("load dup arm64 reloc");
    assert_eq!(arm_obj.metadata.get("macho.relocations.applied"), None);
    assert_eq!(
        arm_obj
            .metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("2")
    );
    assert!(
        arm_obj
            .warnings
            .iter()
            .any(|w| w.contains("duplicate branch relocations at offset 0x0")),
        "missing dup warning: {:?}",
        arm_obj.warnings
    );

    // X86_64: two X86_64_RELOC_BRANCH at r_address = 1, plus one valid non-duplicate at 6.
    let x86_body = [0xe8u8, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3];
    let x86 = build_multisection_object(
        0x0100_0007,
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            addr: 0,
            size_override: None,
            align: 0,
            flags: 0x8000_0400,
            body: &x86_body,
            relocs: &[
                (1, 0, true, 2, true, 2),
                (1, 0, true, 2, true, 2),
                (6, 0, true, 2, true, 2),
            ],
            extra_nreloc: 0,
            reloff_override: None,
        }],
        &[SynthSym {
            name: "_target",
            ntype: 0x0f,
            nsect: 1,
            nvalue: 10,
        }],
    );
    let x86_obj = load(&x86, &LoadOptions::default()).expect("load dup x86_64 reloc");
    assert_eq!(
        x86_obj
            .metadata
            .get("macho.relocations.applied")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        x86_obj
            .metadata
            .get("macho.relocations.unresolved")
            .map(String::as_str),
        Some("2")
    );
    assert_eq!(x86_call_target(&x86_obj, 0x1_0000_0005), 0x1_0000_000a);
    assert!(
        x86_obj
            .warnings
            .iter()
            .any(|w| w.contains("duplicate branch relocations at offset 0x1")),
        "missing dup warning: {:?}",
        x86_obj.warnings
    );
}

#[test]
fn data_ranges_same_span_warns_deterministically_by_index() {
    // Three sections: __sec_a and __sec_b share identical file_offset/file_size covering
    // __text's reloc table; the tie-breaker must pick the lowest section index (__sec_a).
    let header_size = 32usize;
    let seg_cmd_size = 72usize + 3 * 80usize;
    let sym_cmd_size = 24usize;
    let sizeofcmds = seg_cmd_size + sym_cmd_size;
    let data_off = header_size + sizeofcmds;
    let data_body = [0x9400_0000u32.to_le_bytes(), 0xd65f_03c0u32.to_le_bytes()].concat();
    let rel_off = data_off + data_body.len();
    let symoff = rel_off + 8;
    let strtab = b"\0_callee\0";
    let stroff = symoff + 16;

    let mut b = Vec::new();
    b.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    b.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes()); // MH_OBJECT
    b.extend_from_slice(&2u32.to_le_bytes());
    b.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    b.extend_from_slice(&0x19u32.to_le_bytes());
    b.extend_from_slice(&(seg_cmd_size as u32).to_le_bytes());
    push_fixed16(&mut b, "__TEXT");
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&((data_body.len() + 8) as u64).to_le_bytes());
    b.extend_from_slice(&(data_off as u64).to_le_bytes());
    b.extend_from_slice(&((data_body.len() + 8) as u64).to_le_bytes());
    b.extend_from_slice(&7u32.to_le_bytes());
    b.extend_from_slice(&7u32.to_le_bytes());
    b.extend_from_slice(&3u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());

    // Section 1 (__sec_a) and Section 2 (__sec_b) share identical span covering rel_off.
    for (sect, addr, off, size, nrel, flags) in [
        (
            "__sec_a",
            0u64,
            data_off as u32,
            (data_body.len() + 8) as u64,
            0u32,
            0u32,
        ),
        (
            "__sec_b",
            0x100u64,
            data_off as u32,
            (data_body.len() + 8) as u64,
            0u32,
            0u32,
        ),
        (
            "__text",
            0x200u64,
            data_off as u32,
            data_body.len() as u64,
            1u32,
            0x8000_0400u32,
        ),
    ] {
        push_fixed16(&mut b, sect);
        push_fixed16(&mut b, "__TEXT");
        b.extend_from_slice(&addr.to_le_bytes());
        b.extend_from_slice(&size.to_le_bytes());
        b.extend_from_slice(&off.to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&(if nrel > 0 { rel_off as u32 } else { 0 }).to_le_bytes());
        b.extend_from_slice(&nrel.to_le_bytes());
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
    }

    b.extend_from_slice(&0x2u32.to_le_bytes());
    b.extend_from_slice(&(sym_cmd_size as u32).to_le_bytes());
    b.extend_from_slice(&(symoff as u32).to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&(stroff as u32).to_le_bytes());
    b.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

    b.extend_from_slice(&data_body);
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&((1u32 << 24) | (2u32 << 25) | (1u32 << 27) | (2u32 << 28)).to_le_bytes());
    push_nlist64(&mut b, 1, 0x0f, 3, 0x204);
    b.extend_from_slice(strtab);

    let obj = load(&b, &LoadOptions::default()).expect("load duplicate data span object");
    assert_eq!(obj.metadata.get("macho.relocations.applied"), None);
    assert!(
        obj.warnings
            .iter()
            .any(|w| w.contains("overlaps section __TEXT,__sec_a data")),
        "expected deterministic __TEXT,__sec_a overlap warning, got: {:?}",
        obj.warnings
    );
}

#[test]
fn x86_64_sse4a_last_rep_prefix_wins_and_extrq_reg0() {
    let reject_cases: &[(&str, &[u8], u32)] = &[
        (
            "f3_f2_insertq_imm2_e8",
            &[0xf3, 0xf2, 0x0f, 0x78, 0xc1, 0x50, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        (
            "66_f3_f2_insertq_imm2_e8",
            &[
                0x66, 0xf3, 0xf2, 0x0f, 0x78, 0xc1, 0x50, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            8,
        ),
        (
            "f3_66_f2_insertq_imm2_e8",
            &[
                0xf3, 0x66, 0xf2, 0x0f, 0x78, 0xc1, 0x50, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            8,
        ),
        (
            "67_f3_f2_insertq_imm2_e8",
            &[
                0x67, 0xf3, 0xf2, 0x0f, 0x78, 0xc1, 0x50, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            8,
        ),
        (
            "f3_f2_48_insertq_imm2_e8",
            &[
                0xf3, 0xf2, 0x48, 0x0f, 0x78, 0xc1, 0x50, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            8,
        ),
        (
            "f2_f3_f2_insertq_imm2_e8",
            &[
                0xf2, 0xf3, 0xf2, 0x0f, 0x78, 0xc1, 0x50, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            8,
        ),
        (
            "f2_66_insertq_imm2_e8",
            &[0xf2, 0x66, 0x0f, 0x78, 0xc1, 0x50, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        (
            "66_extrq_reg1_imm2_e8",
            &[0x66, 0x0f, 0x78, 0xc8, 0x50, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "66_extrq_reg1_then_call",
            &[0x66, 0x0f, 0x78, 0xc8, 0x08, 0x04, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        // `F3` last-rep and `66`/`F2` with `mod != 3` are invalid (`(bad)` in GNU objdump, `#UD` in AMD64 APM).
        (
            "66_vmread_mem_call",
            &[0x66, 0x0f, 0x78, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "f3_vmread_call",
            &[0xf3, 0x0f, 0x78, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "66_f3_vmread_call",
            &[0x66, 0xf3, 0x0f, 0x78, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "f2_f3_vmread_then_call",
            &[0xf2, 0xf3, 0x0f, 0x78, 0xc1, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "f3_f2_f3_vmread_then_call",
            &[0xf3, 0xf2, 0xf3, 0x0f, 0x78, 0xc1, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        (
            "f3_66_vmread_then_call",
            &[0xf3, 0x66, 0x0f, 0x78, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
    ];
    for &(label, body, rel_off) in reject_cases {
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: body.len() as u64 - 1,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            obj.memory.slice(Addr(0x1_0000_0000), body.len() as u64),
            Some(body),
            "{label} bytes mutated"
        );
        assert_eq!(
            obj.metadata.get("macho.relocations.applied"),
            None,
            "{label} applied"
        );
        assert_eq!(
            obj.metadata
                .get("macho.relocations.unresolved")
                .map(String::as_str),
            Some("1"),
            "{label} unresolved"
        );
    }

    let valid_cases: &[(&str, &[u8], u32)] = &[
        (
            "f3_f2_insertq_then_call",
            &[0xf3, 0xf2, 0x0f, 0x78, 0xc1, 0x08, 0x04, 0xe8, 0, 0, 0, 0],
            8,
        ),
        (
            "f2_48_insertq_reg1_then_call",
            &[0xf2, 0x48, 0x0f, 0x78, 0xc8, 0x08, 0x04, 0xe8, 0, 0, 0, 0],
            8,
        ),
        (
            "66_f2_insertq_reg1_then_call",
            &[0x66, 0xf2, 0x0f, 0x78, 0xc8, 0x08, 0x04, 0xe8, 0, 0, 0, 0],
            8,
        ),
    ];
    for &(label, code, rel_off) in valid_cases {
        let mut body = code.to_vec();
        let target_off = body.len() as u64;
        body.push(0xc3);
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: &body,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: target_off,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            obj.metadata
                .get("macho.relocations.applied")
                .map(String::as_str),
            Some("1"),
            "{label} applied: {:?}",
            obj.metadata
        );
        assert_eq!(
            obj.metadata.get("macho.relocations.unresolved"),
            None,
            "{label} unresolved"
        );
        assert_eq!(
            x86_call_target(&obj, 0x1_0000_0000 + (rel_off - 1) as u64),
            0x1_0000_0000 + target_off,
            "{label} target"
        );
    }
}

#[test]
fn x86_64_rejects_opsize_override_on_branches_and_jcc() {
    let reject_cases: &[(&str, &[u8], u32)] = &[
        (
            "66_48_e8_rel32_byte5_e8",
            &[0x66, 0x48, 0xe8, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "66_48_e9_rel32_byte5_e8",
            &[0x66, 0x48, 0xe9, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "66_e8_rel32_byte4_e8",
            &[0x66, 0xe8, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "66_e9_rel32_byte4_e8",
            &[0x66, 0xe9, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "66_48_0f_84_rel32_byte6_e8",
            &[0x66, 0x48, 0x0f, 0x84, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        (
            "66_0f_84_rel32_byte5_e8",
            &[0x66, 0x0f, 0x84, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        ("66_e8", &[0x66, 0xe8, 0, 0, 0, 0, 0xc3], 2),
        ("66_e9", &[0x66, 0xe9, 0, 0, 0, 0, 0xc3], 2),
        ("66_0f_84", &[0x66, 0x0f, 0x84, 0, 0, 0, 0, 0xc3], 3),
    ];
    for &(label, body, rel_off) in reject_cases {
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: body.len() as u64 - 1,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            obj.memory.slice(Addr(0x1_0000_0000), body.len() as u64),
            Some(body),
            "{label} bytes mutated"
        );
        assert_eq!(
            obj.metadata.get("macho.relocations.applied"),
            None,
            "{label} applied"
        );
        assert_eq!(
            obj.metadata
                .get("macho.relocations.unresolved")
                .map(String::as_str),
            Some("1"),
            "{label} unresolved"
        );
    }

    let valid_cases: &[(&str, &[u8], u32)] = &[
        ("jmp_rel32", &[0xe9, 0, 0, 0, 0], 1),
        ("je_rel32", &[0x0f, 0x84, 0, 0, 0, 0], 2),
    ];
    for &(label, code, rel_off) in valid_cases {
        let mut body = code.to_vec();
        // Pad with two NOPs so the patched rel32 displacement is non-zero (+2).
        body.extend_from_slice(&[0x90, 0x90]);
        let target_off = body.len() as u64;
        body.push(0xc3);
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: &body,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: target_off,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            obj.metadata
                .get("macho.relocations.applied")
                .map(String::as_str),
            Some("1"),
            "{label} applied"
        );
        assert_eq!(
            obj.metadata.get("macho.relocations.unresolved"),
            None,
            "{label} unresolved"
        );
        let patched = obj
            .memory
            .slice(Addr(0x1_0000_0000), body.len() as u64)
            .expect("patched bytes");
        assert_eq!(
            &patched[..rel_off as usize],
            &code[..rel_off as usize],
            "{label} opcode mutated"
        );
        assert_eq!(
            &patched[code.len()..],
            &[0x90, 0x90, 0xc3],
            "{label} trailing bytes mutated"
        );
        let disp = i32::from_le_bytes(
            patched[rel_off as usize..rel_off as usize + 4]
                .try_into()
                .unwrap(),
        );
        let target = ((0x1_0000_0000i128 + code.len() as i128) + disp as i128) as u64;
        assert_eq!(target, 0x1_0000_0000 + target_off, "{label} target");
    }
}

#[test]
fn x86_64_rejects_lock_prefix_on_branches_and_jcc() {
    let reject_cases: &[(&str, &[u8], u32)] = &[
        ("lock_e8", &[0xf0, 0xe8, 0, 0, 0, 0, 0xc3], 2),
        ("lock_e9", &[0xf0, 0xe9, 0, 0, 0, 0, 0xc3], 2),
        ("lock_0f_84", &[0xf0, 0x0f, 0x84, 0, 0, 0, 0, 0xc3], 3),
        ("lock_48_e8", &[0xf0, 0x48, 0xe8, 0, 0, 0, 0, 0xc3], 3),
        (
            "67_lock_0f_85",
            &[0x67, 0xf0, 0x0f, 0x85, 0, 0, 0, 0, 0xc3],
            4,
        ),
        ("lock_2e_e9", &[0xf0, 0x2e, 0xe9, 0, 0, 0, 0, 0xc3], 3),
    ];
    for &(label, body, rel_off) in reject_cases {
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: body.len() as u64 - 1,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            obj.memory.slice(Addr(0x1_0000_0000), body.len() as u64),
            Some(body),
            "{label} bytes mutated"
        );
        assert_eq!(
            obj.metadata.get("macho.relocations.applied"),
            None,
            "{label} applied"
        );
        assert_eq!(
            obj.metadata
                .get("macho.relocations.unresolved")
                .map(String::as_str),
            Some("1"),
            "{label} unresolved"
        );
    }

    // Valid `lock addl $1, (%rax); callq _target` must still patch cleanly.
    let body = [0xf0u8, 0x83, 0x00, 0x01, 0xe8, 0, 0, 0, 0, 0xc3];
    let data = build_multisection_object(
        0x0100_0007,
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            addr: 0,
            size_override: None,
            align: 0,
            flags: 0x8000_0400,
            body: &body,
            relocs: &[(5, 0, true, 2, true, 2)],
            extra_nreloc: 0,
            reloff_override: None,
        }],
        &[SynthSym {
            name: "_target",
            ntype: 0x0f,
            nsect: 1,
            nvalue: 9,
        }],
    );
    let obj = load(&data, &LoadOptions::default()).expect("lock addl then call");
    assert_eq!(
        obj.metadata
            .get("macho.relocations.applied")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(obj.metadata.get("macho.relocations.unresolved"), None);
    assert_eq!(x86_call_target(&obj, 0x1_0000_0004), 0x1_0000_0009);
}

#[test]
fn x86_64_r8_rejects_xop_invalid_sse4a_and_c6_c7_encodings() {
    let reject_cases: &[(&str, &[u8], u32)] = &[
        // AMD64 XOP prefix (0x8f with ModRM.reg != 0) must not desync into disp8+imm32 `0xe8`.
        (
            "xop_bextr_mid_e8",
            &[0x8f, 0xea, 0x78, 0x10, 0x40, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "xop_lwpins_mid_e8",
            &[0x8f, 0xea, 0x78, 0x12, 0x40, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        // Invalid `0x8f /1..=/7` (#UD on Intel64).
        (
            "8f_c8_reg1_then_e8",
            &[0x8f, 0xc8, 0xe8, 0, 0, 0, 0, 0xc3],
            3,
        ),
        (
            "8f_08_reg1_then_e8",
            &[0x8f, 0x08, 0xe8, 0, 0, 0, 0, 0xc3],
            3,
        ),
        // Invalid `0x0f 0x78` prefix/mod combinations and LOCK prefix.
        (
            "f3_66_0f_78_c0_then_e8",
            &[0xf3, 0x66, 0x0f, 0x78, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "66_f3_0f_78_c0_then_e8",
            &[0x66, 0xf3, 0x0f, 0x78, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "f2_f3_0f_78_c0_then_e8",
            &[0xf2, 0xf3, 0x0f, 0x78, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "f3_0f_78_c0_then_e8",
            &[0xf3, 0x0f, 0x78, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "66_0f_78_00_then_e8",
            &[0x66, 0x0f, 0x78, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "f2_0f_78_00_then_e8",
            &[0xf2, 0x0f, 0x78, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "66_f2_0f_78_00_then_e8",
            &[0x66, 0xf2, 0x0f, 0x78, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "f3_f2_0f_78_01_then_e8",
            &[0xf3, 0xf2, 0x0f, 0x78, 0x01, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "lock_0f_78_c0_then_e8",
            &[0xf0, 0x0f, 0x78, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "lock_66_0f_78_c0_then_e8",
            &[
                0xf0, 0x66, 0x0f, 0x78, 0xc0, 0x08, 0x04, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            8,
        ),
        (
            "lock_f2_0f_78_c0_then_e8",
            &[
                0xf0, 0xf2, 0x0f, 0x78, 0xc0, 0x08, 0x04, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            8,
        ),
        // `F3 0F 79` is invalid in AMD64 APM / GNU objdump.
        (
            "f3_0f_79_c0_then_e8",
            &[0xf3, 0x0f, 0x79, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "f3_66_0f_79_c0_then_e8",
            &[0xf3, 0x66, 0x0f, 0x79, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "f2_f3_0f_79_c0_then_e8",
            &[0xf2, 0xf3, 0x0f, 0x79, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        // Invalid `0xc6`/`0xc7` ModRM.reg extensions (only `/0` and `modrm == 0xf8` TSX are valid).
        (
            "c6_c8_reg1_then_e8",
            &[0xc6, 0xc8, 0x01, 0xe8, 0, 0, 0, 0, 0xc3],
            4,
        ),
        (
            "c6_f0_reg6_then_e8",
            &[0xc6, 0xf0, 0x01, 0xe8, 0, 0, 0, 0, 0xc3],
            4,
        ),
        (
            "c6_f9_reg7_rm1_then_e8",
            &[0xc6, 0xf9, 0x01, 0xe8, 0, 0, 0, 0, 0xc3],
            4,
        ),
        (
            "c6_38_reg7_mem_then_e8",
            &[0xc6, 0x38, 0x01, 0xe8, 0, 0, 0, 0, 0xc3],
            4,
        ),
        (
            "c7_c8_reg1_then_e8",
            &[0xc7, 0xc8, 1, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        (
            "c7_f0_reg6_then_e8",
            &[0xc7, 0xf0, 1, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        (
            "c7_f9_reg7_rm1_then_e8",
            &[0xc7, 0xf9, 1, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        (
            "c7_38_reg7_mem_then_e8",
            &[0xc7, 0x38, 1, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
    ];
    for &(label, body, rel_off) in reject_cases {
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: body.len() as u64 - 1,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            obj.memory.slice(Addr(0x1_0000_0000), body.len() as u64),
            Some(body),
            "{label} bytes mutated"
        );
        assert_eq!(
            obj.metadata.get("macho.relocations.applied"),
            None,
            "{label} applied"
        );
        assert_eq!(
            obj.metadata
                .get("macho.relocations.unresolved")
                .map(String::as_str),
            Some("1"),
            "{label} unresolved"
        );
    }

    let valid_cases: &[(&str, &[u8], u32)] = &[
        ("pop_rax_call", &[0x8f, 0xc0, 0xe8, 0, 0, 0, 0], 3),
        ("pop_mem_rax_call", &[0x8f, 0x00, 0xe8, 0, 0, 0, 0], 3),
        ("pop_r8_call", &[0x41, 0x8f, 0xc0, 0xe8, 0, 0, 0, 0], 4),
        (
            "66_44_extrq_imm_call",
            &[0x66, 0x44, 0x0f, 0x78, 0xc0, 0x08, 0x04, 0xe8, 0, 0, 0, 0],
            8,
        ),
        (
            "66_f3_f2_insertq_8b_call",
            &[
                0x66, 0xf3, 0xf2, 0x0f, 0x78, 0xc1, 0x08, 0x04, 0xe8, 0, 0, 0, 0,
            ],
            9,
        ),
        ("c6_movb_call", &[0xc6, 0xc0, 0x01, 0xe8, 0, 0, 0, 0], 4),
        ("c6_xabort_call", &[0xc6, 0xf8, 0x01, 0xe8, 0, 0, 0, 0], 4),
        (
            "41_c6_xabort_call",
            &[0x41, 0xc6, 0xf8, 0x01, 0xe8, 0, 0, 0, 0],
            5,
        ),
        (
            "c7_movl_call",
            &[0xc7, 0xc0, 1, 0, 0, 0, 0xe8, 0, 0, 0, 0],
            7,
        ),
        (
            "c7_xbegin_call",
            &[0xc7, 0xf8, 1, 0, 0, 0, 0xe8, 0, 0, 0, 0],
            7,
        ),
        (
            "66_c7_xbeginw_call",
            &[0x66, 0xc7, 0xf8, 1, 0, 0xe8, 0, 0, 0, 0],
            6,
        ),
        (
            "48_c7_xbegin_call",
            &[0x48, 0xc7, 0xf8, 1, 0, 0, 0, 0xe8, 0, 0, 0, 0],
            8,
        ),
    ];
    for &(label, code, rel_off) in valid_cases {
        let mut body = code.to_vec();
        let target_off = body.len() as u64;
        body.push(0xc3);
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: &body,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: target_off,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            obj.metadata
                .get("macho.relocations.applied")
                .map(String::as_str),
            Some("1"),
            "{label} applied"
        );
        assert_eq!(
            obj.metadata.get("macho.relocations.unresolved"),
            None,
            "{label} unresolved"
        );
        assert_eq!(
            x86_call_target(&obj, 0x1_0000_0000 + (rel_off - 1) as u64),
            0x1_0000_0000 + target_off,
            "{label} target"
        );
    }
}

#[test]
fn x86_64_r9_rejects_invalid_0f79_lea_fe_and_ff_encodings() {
    let reject_cases: &[(&str, &[u8], u32)] = &[
        // `66`/`F2 0F 79` (`EXTRQ`/`INSERTQ` reg-reg) require `mod == 3`.
        (
            "66_0f_79_00_then_e8",
            &[0x66, 0x0f, 0x79, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "f2_0f_79_00_then_e8",
            &[0xf2, 0x0f, 0x79, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "66_0f_79_05_rip_then_e8",
            &[0x66, 0x0f, 0x79, 0x05, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3],
            9,
        ),
        (
            "f2_0f_79_05_rip_then_e8",
            &[0xf2, 0x0f, 0x79, 0x05, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3],
            9,
        ),
        (
            "66_0f_79_04_25_sib_then_e8",
            &[
                0x66, 0x0f, 0x79, 0x04, 0x25, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3,
            ],
            10,
        ),
        (
            "66_0f_79_04_sib_smuggled_e8",
            &[0x66, 0x0f, 0x79, 0x04, 0xe8, 0, 0, 0, 0, 0x90, 0xc3],
            5,
        ),
        (
            "f3_f2_0f_79_00_then_e8",
            &[0xf3, 0xf2, 0x0f, 0x79, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "66_f2_0f_79_00_then_e8",
            &[0x66, 0xf2, 0x0f, 0x79, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "f2_66_0f_79_00_then_e8",
            &[0xf2, 0x66, 0x0f, 0x79, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "66_f3_f2_0f_79_00_then_e8",
            &[0x66, 0xf3, 0xf2, 0x0f, 0x79, 0x00, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        // `LOCK` is invalid on `VMWRITE`, `EXTRQ`, and `INSERTQ`.
        (
            "f0_0f_79_c0_lock_then_e8",
            &[0xf0, 0x0f, 0x79, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "f0_66_0f_79_c0_lock_then_e8",
            &[0xf0, 0x66, 0x0f, 0x79, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        (
            "f0_f2_0f_79_c0_lock_then_e8",
            &[0xf0, 0xf2, 0x0f, 0x79, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            6,
        ),
        // `0f78_edge` truncated / non-`/0` `EXTRQ` forms.
        (
            "66_0f_78_c0_noimm_then_e8",
            &[0x66, 0x0f, 0x78, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "f2_0f_78_c0_noimm_then_e8",
            &[0xf2, 0x0f, 0x78, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            5,
        ),
        (
            "66_0f_78_c8_0804_then_e8",
            &[0x66, 0x0f, 0x78, 0xc8, 0x08, 0x04, 0xe8, 0, 0, 0, 0, 0xc3],
            7,
        ),
        // Invalid `0x8d` (`mod == 3`), `0xfe /2..=/7`, `0xff /7`, and far `0xff /3`/`/5` reg forms.
        (
            "8d_c0_lea_reg_then_e8",
            &[0x8d, 0xc0, 0xe8, 0, 0, 0, 0, 0xc3],
            3,
        ),
        (
            "fe_10_bad_then_e8",
            &[0xfe, 0x10, 0xe8, 0, 0, 0, 0, 0xc3],
            3,
        ),
        (
            "fe_38_bad_then_e8",
            &[0xfe, 0x38, 0xe8, 0, 0, 0, 0, 0xc3],
            3,
        ),
        (
            "ff_38_bad_then_e8",
            &[0xff, 0x38, 0xe8, 0, 0, 0, 0, 0xc3],
            3,
        ),
        (
            "ff_d8_lcall_reg_then_e8",
            &[0xff, 0xd8, 0xe8, 0, 0, 0, 0, 0xc3],
            3,
        ),
        (
            "ff_e8_ljmp_reg_then_e8",
            &[0xff, 0xe8, 0xe8, 0, 0, 0, 0, 0xc3],
            3,
        ),
    ];
    for &(label, body, rel_off) in reject_cases {
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: body.len() as u64 - 1,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            obj.memory.slice(Addr(0x1_0000_0000), body.len() as u64),
            Some(body),
            "{label} bytes mutated"
        );
        assert_eq!(
            obj.metadata.get("macho.relocations.applied"),
            None,
            "{label} applied"
        );
        assert_eq!(
            obj.metadata
                .get("macho.relocations.unresolved")
                .map(String::as_str),
            Some("1"),
            "{label} unresolved"
        );
    }

    let valid_cases: &[(&str, &[u8], u32)] = &[
        ("vmwrite_reg_call", &[0x0f, 0x79, 0xc0, 0xe8, 0, 0, 0, 0], 4),
        ("vmwrite_mem_call", &[0x0f, 0x79, 0x00, 0xe8, 0, 0, 0, 0], 4),
        (
            "66_extrq_reg0_call",
            &[0x66, 0x0f, 0x79, 0xc0, 0xe8, 0, 0, 0, 0],
            5,
        ),
        (
            "66_extrq_reg1_call",
            &[0x66, 0x0f, 0x79, 0xc8, 0xe8, 0, 0, 0, 0],
            5,
        ),
        (
            "f2_insertq_reg0_call",
            &[0xf2, 0x0f, 0x79, 0xc0, 0xe8, 0, 0, 0, 0],
            5,
        ),
        (
            "f2_insertq_reg1_call",
            &[0xf2, 0x0f, 0x79, 0xc8, 0xe8, 0, 0, 0, 0],
            5,
        ),
        (
            "f3_f2_insertq_reg_call",
            &[0xf3, 0xf2, 0x0f, 0x79, 0xc0, 0xe8, 0, 0, 0, 0],
            6,
        ),
        (
            "66_f3_f2_44_insertq_reg_call",
            &[0x66, 0xf3, 0xf2, 0x44, 0x0f, 0x79, 0xc8, 0xe8, 0, 0, 0, 0],
            8,
        ),
        (
            "f3_f2_0f78_insertq_imm_call",
            &[0xf3, 0xf2, 0x0f, 0x78, 0xc0, 0x08, 0x04, 0xe8, 0, 0, 0, 0],
            8,
        ),
        (
            "f2_0f78_insertq_reg1_imm_call",
            &[0xf2, 0x0f, 0x78, 0xc8, 0x08, 0x04, 0xe8, 0, 0, 0, 0],
            7,
        ),
        ("lea_mem_call", &[0x8d, 0x00, 0xe8, 0, 0, 0, 0], 3),
        ("incb_mem_call", &[0xfe, 0x00, 0xe8, 0, 0, 0, 0], 3),
        ("decb_mem_call", &[0xfe, 0x08, 0xe8, 0, 0, 0, 0], 3),
        ("lcall_mem_call", &[0xff, 0x18, 0xe8, 0, 0, 0, 0], 3),
        ("ljmp_mem_call", &[0xff, 0x28, 0xe8, 0, 0, 0, 0], 3),
        ("pushq_mem_call", &[0xff, 0x30, 0xe8, 0, 0, 0, 0], 3),
    ];
    for &(label, code, rel_off) in valid_cases {
        let mut body = code.to_vec();
        // Pad with two NOPs so the patched rel32 displacement is non-zero (+2).
        body.extend_from_slice(&[0x90, 0x90]);
        let target_off = body.len() as u64;
        body.push(0xc3);
        let data = build_multisection_object(
            0x0100_0007,
            &[SynthSection {
                seg: "__TEXT",
                sect: "__text",
                addr: 0,
                size_override: None,
                align: 0,
                flags: 0x8000_0400,
                body: &body,
                relocs: &[(rel_off, 0, true, 2, true, 2)],
                extra_nreloc: 0,
                reloff_override: None,
            }],
            &[SynthSym {
                name: "_target",
                ntype: 0x0f,
                nsect: 1,
                nvalue: target_off,
            }],
        );
        let obj = load(&data, &LoadOptions::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            obj.metadata
                .get("macho.relocations.applied")
                .map(String::as_str),
            Some("1"),
            "{label} applied"
        );
        assert_eq!(
            obj.metadata.get("macho.relocations.unresolved"),
            None,
            "{label} unresolved"
        );
        assert_eq!(
            x86_call_target(&obj, 0x1_0000_0000 + (rel_off - 1) as u64),
            0x1_0000_0000 + target_off,
            "{label} target"
        );
    }
}
