use crate::migrate::{migrate_entry, ExecIndex, MigrationStatus};
use crate::pattern::{Pattern, SigFormat};
use crate::pe::PeImage;
use crate::sigmake::{generate_signature, MakeOptions};

/// Minimal valid PE64 builder with `.text` (RVA 0x1000), `.rdata` (RVA 0x2000), `.reloc` (RVA 0x3000).
fn build_pe64(text: &[u8], rdata: &[u8], reloc_rvas: &[u32]) -> Vec<u8> {
    let mut reloc = Vec::new();
    if !reloc_rvas.is_empty() {
        // Single relocation block covering page 0x1000.
        reloc.extend_from_slice(&0x1000u32.to_le_bytes());
        let mut entries: Vec<u16> = reloc_rvas
            .iter()
            .map(|&r| (10u16 << 12) | ((r - 0x1000) as u16))
            .collect();
        if entries.len() % 2 != 0 {
            entries.push(0); // padding IMAGE_REL_BASED_ABSOLUTE
        }
        let block_size = (8 + entries.len() * 2) as u32;
        reloc.extend_from_slice(&block_size.to_le_bytes());
        for e in entries {
            reloc.extend_from_slice(&e.to_le_bytes());
        }
    }

    let text_raw = 0x400usize;
    let text_size = align_up(text.len().max(1), 0x200);
    let rdata_raw = text_raw + text_size;
    let rdata_size = align_up(rdata.len().max(1), 0x200);
    let reloc_raw = rdata_raw + rdata_size;
    let reloc_size = align_up(reloc.len().max(1), 0x200);
    let total = reloc_raw + reloc_size;

    let mut img = vec![0u8; total];

    // DOS header
    img[0..2].copy_from_slice(b"MZ");
    img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    // PE signature + COFF header (20 bytes)
    let pe = 0x80usize;
    img[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    img[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    img[coff + 2..coff + 4].copy_from_slice(&3u16.to_le_bytes()); // 3 sections
    img[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // OptionalHeader64 size
    img[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes()); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL

    // Optional header PE32+ (240 bytes)
    let opt = coff + 20;
    img[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
    img[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // EntryPoint
    img[opt + 24..opt + 32].copy_from_slice(&0x1_8000_0000u64.to_le_bytes()); // ImageBase
    img[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    img[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    img[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
    img[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
    img[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // Subsystem = CUI
    img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

    // Data directory 5: Base Relocation Table (offset 112 + 5 * 8 = 152)
    if !reloc.is_empty() {
        img[opt + 152..opt + 156].copy_from_slice(&0x3000u32.to_le_bytes());
        img[opt + 156..opt + 160].copy_from_slice(&(reloc.len() as u32).to_le_bytes());
    }

    // Section table
    let secs = opt + 240;
    write_section(
        &mut img[secs..secs + 40],
        b".text\0\0\0",
        0x1000,
        text.len() as u32,
        text_raw as u32,
        text_size as u32,
        0x6000_0020,
    );
    write_section(
        &mut img[secs + 40..secs + 80],
        b".rdata\0\0",
        0x2000,
        rdata.len() as u32,
        rdata_raw as u32,
        rdata_size as u32,
        0x4000_0040,
    );
    write_section(
        &mut img[secs + 80..secs + 120],
        b".reloc\0\0",
        0x3000,
        reloc.len() as u32,
        reloc_raw as u32,
        reloc_size as u32,
        0x4200_0040,
    );

    img[text_raw..text_raw + text.len()].copy_from_slice(text);
    img[rdata_raw..rdata_raw + rdata.len()].copy_from_slice(rdata);
    img[reloc_raw..reloc_raw + reloc.len()].copy_from_slice(&reloc);
    img
}

fn write_section(
    slot: &mut [u8],
    name: &[u8; 8],
    vaddr: u32,
    vsize: u32,
    raw_ptr: u32,
    raw_size: u32,
    chars: u32,
) {
    slot[0..8].copy_from_slice(name);
    slot[8..12].copy_from_slice(&vsize.to_le_bytes());
    slot[12..16].copy_from_slice(&vaddr.to_le_bytes());
    slot[16..20].copy_from_slice(&raw_size.to_le_bytes());
    slot[20..24].copy_from_slice(&raw_ptr.to_le_bytes());
    slot[36..40].copy_from_slice(&chars.to_le_bytes());
}

fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

fn push_lea_rip(buf: &mut Vec<u8>, target_rva: u32) {
    // 48 8D 0D <disp32>  => lea rcx, [rip + disp32]
    let ins_rva = 0x1000 + buf.len() as u32;
    let next_rva = ins_rva + 7;
    let disp = target_rva as i64 - next_rva as i64;
    buf.extend_from_slice(&[0x48, 0x8D, 0x0D]);
    buf.extend_from_slice(&(disp as i32).to_le_bytes());
}

fn push_call_rel(buf: &mut Vec<u8>, target_rva: u32) {
    let ins_rva = 0x1000 + buf.len() as u32;
    let next_rva = ins_rva + 5;
    let disp = target_rva as i64 - next_rva as i64;
    buf.push(0xE8);
    buf.extend_from_slice(&(disp as i32).to_le_bytes());
}

#[test]
fn pattern_parse_and_format_roundtrip() {
    let p = Pattern::parse("48 89 5C 24 ? 57 48 83 EC ??").unwrap();
    assert_eq!(p.format(SigFormat::Ida), "48 89 5C 24 ? 57 48 83 EC ?");
    assert_eq!(p.format(SigFormat::X64dbg), "48 89 5C 24 ?? 57 48 83 EC ??");
    assert_eq!(p.format(SigFormat::Cpp), "\"\\x48\\x89\\x5C\\x24\\x00\\x57\\x48\\x83\\xEC\\x00\", \"xxxx?xxxx?\"");

    let c = Pattern::parse("\\x48\\x8D\\x0D\\x00\\x00\\x00\\x00|xxx????").unwrap();
    assert_eq!(c.format(SigFormat::Ida), "48 8D 0D ? ? ? ?");

    let compact = Pattern::parse("4889??57").unwrap();
    assert_eq!(compact.format(SigFormat::Ida), "48 89 ? 57");

    assert!(Pattern::parse("? ? ?").is_err());
    assert!(Pattern::parse("").is_err());
}

#[test]
fn make_wildcards_call_rip_and_reloc() {
    let rdata = b"target_string_anchor\0";
    let mut text = vec![0xCCu8; 0x10]; // spacer so function isn't at offset 0

    // Function at RVA 0x1010:
    // push rbx; sub rsp, 0x20; lea rcx, [rip -> 0x2000]; call 0x1080; mov rax, imm64(reloc); ret
    let fn_rva = 0x1010u32;
    text.extend_from_slice(&[0x53, 0x48, 0x83, 0xEC, 0x20]);
    push_lea_rip(&mut text, 0x2000);
    push_call_rel(&mut text, 0x1080);
    let mov_imm_rva = 0x1000 + text.len() as u32 + 2;
    text.extend_from_slice(&[0x48, 0xB8]);
    text.extend_from_slice(&0x1_8000_2000u64.to_le_bytes());
    text.extend_from_slice(&[0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3]);

    // Decoy matching through `lea rcx, [rip+?]; call ?` so generator must extend through `mov rax, <reloc>; add rsp, 0x20`
    while text.len() < 0x80 {
        text.push(0xCC);
    }
    text.extend_from_slice(&[0x53, 0x48, 0x83, 0xEC, 0x20]);
    push_lea_rip(&mut text, 0x2000);
    push_call_rel(&mut text, 0x10C0);
    text.extend_from_slice(&[0x48, 0xB8]);
    text.extend_from_slice(&0x1_8000_2000u64.to_le_bytes());
    text.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0x5B, 0xC3]); // differs at +0x28!

    let pe = PeImage::parse(build_pe64(&text, rdata, &[mov_imm_rva])).unwrap();
    assert!(pe.relocs.contains(&mov_imm_rva));
    let secs = pe.target_sections(None).unwrap();
    let res = generate_signature(&pe, fn_rva, &secs, &MakeOptions::default()).unwrap();

    assert!(res.unique);
    assert_eq!(res.matches, 1);
    let ida = res.pattern.format(SigFormat::Ida);
    assert!(ida.contains("48 8D 0D ? ? ? ?"), "got: {ida}");
    assert!(ida.contains("E8 ? ? ? ?"), "got: {ida}");
    assert!(ida.contains("48 B8 ? ? ? ? ? ? ? ?"), "got: {ida}");
    // Verify match hits exact fn_rva
    let hits = res.pattern.scan_sections(&pe, &secs, Some(4));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rva, fn_rva);
}

#[test]
fn migrate_relocates_shifted_and_patched_function() {
    // Old build: function at 0x1010 references "player_controller_init" at 0x2000
    let old_rdata = b"noise_a\0player_controller_init\0";
    let mut old_text = vec![0xCCu8; 0x10];
    let old_fn_rva = 0x1010u32;
    let build_fn = |buf: &mut Vec<u8>, str_rva: u32, callee_rva: u32, extra_nop: bool| {
        buf.extend_from_slice(&[0x40, 0x53, 0x48, 0x83, 0xEC, 0x30]); // push rbx; sub rsp, 30
        if extra_nop {
            buf.extend_from_slice(&[0x48, 0x8B, 0xD9]); // mov rbx, rcx (inserted instruction!)
        } else {
            buf.extend_from_slice(&[0x48, 0x89, 0xCB]); // mov rbx, rcx (alt encoding breaks exact bytes!)
        }
        push_lea_rip(buf, str_rva);
        buf.extend_from_slice(&[0x48, 0x85, 0xC9]); // test rcx, rcx
        buf.extend_from_slice(&[0x74, 0x05]); // je +5
        push_call_rel(buf, callee_rva);
        buf.extend_from_slice(&[0x48, 0x8B, 0xC3]); // mov rax, rbx
        buf.extend_from_slice(&[0x48, 0x83, 0xC4, 0x30, 0x5B, 0xC3]); // add rsp, 30; pop rbx; ret
    };

    build_fn(&mut old_text, 0x2008, 0x10A0, false);
    while old_text.len() < 0xA0 {
        old_text.push(0xCC);
    }
    old_text.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);

    // New build: shifted padding, string moved, encoding changed -> old sig MUST miss!
    let new_rdata = b"longer_padding_prefix_1234\0player_controller_init\0";
    let mut new_text = vec![0xCCu8; 0x40];
    // Add an unrelated decoy function so there's real competition.
    new_text.extend_from_slice(&[0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x33, 0xC0, 0x5F, 0xC3]);
    while new_text.len() < 0x80 {
        new_text.push(0xCC);
    }
    let new_fn_rva = 0x1080u32;
    build_fn(&mut new_text, 0x201B, 0x1120, true);
    while new_text.len() < 0x120 {
        new_text.push(0xCC);
    }
    new_text.extend_from_slice(&[0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3]);

    let old_pe = PeImage::parse(build_pe64(&old_text, old_rdata, &[])).unwrap();
    let new_pe = PeImage::parse(build_pe64(&new_text, new_rdata, &[])).unwrap();
    let old_secs = old_pe.target_sections(None).unwrap();
    let new_secs = new_pe.target_sections(None).unwrap();

    // Intentionally craft a tight old signature that includes the changed encoding (48 89 CB).
    let old_sig = Pattern::parse("40 53 48 83 EC 30 48 89 CB 48 8D 0D ? ? ? ?").unwrap();
    assert_eq!(old_sig.scan_sections(&old_pe, &old_secs, Some(4)).len(), 1);
    assert_eq!(old_sig.scan_sections(&new_pe, &new_secs, Some(4)).len(), 0);

    let new_idx = ExecIndex::build(&new_pe, new_secs.clone());
    let outcome = migrate_entry(
        &old_pe,
        &old_secs,
        &new_idx,
        &old_sig,
        Some(old_fn_rva),
        SigFormat::Ida,
        0.60,
        &MakeOptions::default(),
    );

    assert_eq!(outcome.status, MigrationStatus::Fixed, "reason: {}", outcome.reason);
    assert_eq!(outcome.new_rva, Some(new_fn_rva));
    let new_pat = Pattern::parse(outcome.new_pattern.as_deref().unwrap()).unwrap();
    let hits = new_pat.scan_sections(&new_pe, &new_secs, Some(4));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rva, new_fn_rva);
}
