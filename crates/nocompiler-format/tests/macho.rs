//! Mach-O loading.
//!
//! There is no macOS linker here, so the objects come from clang, which
//! cross-compiles them without a sysroot, and the image path is exercised by a
//! synthesized file. `llvm-objdump` is the cross-check for the objects.

use std::path::{Path, PathBuf};
use std::process::Command;

use nocompiler_core::{Addr, Arch, Bits, Evidence};
use nocompiler_format::{Format, LoadOptions, load, macho};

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
