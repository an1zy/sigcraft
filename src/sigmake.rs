use crate::pattern::Pattern;
use crate::pe::{PeImage, Section};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Register};

#[derive(Debug, Clone)]
pub struct MakeOptions {
    pub min_bytes: usize,
    pub max_bytes: usize,
    pub wildcard_stack: bool,
    pub wildcard_imm32: bool,
}

impl Default for MakeOptions {
    fn default() -> Self {
        Self {
            min_bytes: 5,
            max_bytes: 96,
            wildcard_stack: false,
            wildcard_imm32: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MakeResult {
    pub pattern: Pattern,
    pub rva: u32,
    pub section: String,
    pub unique: bool,
    pub matches: usize,
    pub instructions: usize,
}

pub fn generate_signature(
    pe: &PeImage,
    rva: u32,
    sections: &[&Section],
    opts: &MakeOptions,
) -> Result<MakeResult, String> {
    let sec = pe
        .section_for_rva(rva)
        .ok_or_else(|| format!("RVA 0x{rva:X} does not belong to any section"))?;
    let mut max_read = opts.max_bytes.saturating_add(16);
    let mut fn_limit = opts.max_bytes;
    if let Some((_, fn_end)) = pe.function_bounds(rva) {
        let avail = fn_end.saturating_sub(rva) as usize;
        if avail >= opts.min_bytes {
            max_read = max_read.min(avail);
            fn_limit = fn_limit.min(avail);
        }
    }
    let data = pe
        .read_rva_from(rva, max_read)
        .ok_or_else(|| format!("failed to read bytes at RVA 0x{rva:X}"))?;
    if data.is_empty() {
        return Err(format!("no bytes available at RVA 0x{rva:X}"));
    }

    let mut decoder = Decoder::with_ip(pe.bitness(), data, rva as u64, DecoderOptions::NONE);
    let mut instr = Instruction::default();
    let mut bytes = Vec::with_capacity(fn_limit);
    let mut mask = Vec::with_capacity(fn_limit);
    let mut instr_count = 0usize;
    let mut cur_off = 0usize;

    let mut best_unique: Option<(Pattern, usize)> = None;

    while decoder.can_decode() && bytes.len() < fn_limit {
        decoder.decode_out(&mut instr);
        if instr.is_invalid() {
            break;
        }
        let ilen = instr.len();
        if cur_off + ilen > data.len() {
            break;
        }
        let raw = &data[cur_off..cur_off + ilen];
        let mut imask = vec![true; ilen];
        let instr_rva = rva.wrapping_add(cur_off as u32);
        apply_wildcards(pe, &mut decoder, &instr, instr_rva, &mut imask, opts);

        bytes.extend_from_slice(raw);
        mask.extend_from_slice(&imask);
        cur_off += ilen;
        instr_count += 1;

        if bytes.len() >= opts.min_bytes {
            let mut candidate = Pattern::from_masked(bytes.clone(), mask.clone());
            candidate.trim_trailing_wildcards();
            if candidate.len() >= opts.min_bytes && candidate.mask.iter().any(|&m| m) {
                let hits = candidate.count_in_sections(pe, sections, 2);
                if hits == 1 {
                    best_unique = Some((candidate, instr_count));
                    break;
                }
            }
        }
    }

    if let Some((pat, n_ins)) = best_unique {
        return Ok(MakeResult {
            pattern: pat,
            rva,
            section: sec.name.clone(),
            unique: true,
            matches: 1,
            instructions: n_ins,
        });
    }

    // Fallback: could not reach uniqueness within max_bytes; report actual count.
    let mut pat = Pattern::from_masked(bytes, mask);
    pat.trim_trailing_wildcards();
    if pat.is_empty() || !pat.mask.iter().any(|&m| m) {
        return Err(format!("could not decode a valid signature at RVA 0x{rva:X}"));
    }
    let hits = pat.count_in_sections(pe, sections, 999);
    Ok(MakeResult {
        pattern: pat,
        rva,
        section: sec.name.clone(),
        unique: hits == 1,
        matches: hits,
        instructions: instr_count,
    })
}

pub fn apply_wildcards(
    pe: &PeImage,
    decoder: &mut Decoder<'_>,
    instr: &Instruction,
    instr_rva: u32,
    imask: &mut [bool],
    opts: &MakeOptions,
) {
    let offs = decoder.get_constant_offsets(instr);
    let is_branch = matches!(
        instr.flow_control(),
        FlowControl::Call
            | FlowControl::UnconditionalBranch
            | FlowControl::ConditionalBranch
    );

    if is_branch && offs.has_immediate() {
        mask_range(imask, offs.immediate_offset(), offs.immediate_size());
    }

    if offs.has_displacement() {
        let disp_off = offs.displacement_offset();
        let disp_size = offs.displacement_size();
        let disp_rva = instr_rva.wrapping_add(disp_off as u32);
        let is_stack = matches!(
            instr.memory_base(),
            Register::RSP | Register::RBP | Register::ESP | Register::EBP
        );
        if instr.is_ip_rel_memory_operand()
            || disp_size >= 4
            || pe.has_reloc_in(disp_rva, disp_size as u32)
            || (opts.wildcard_stack && is_stack)
        {
            mask_range(imask, disp_off, disp_size);
        }
    }

    if offs.has_immediate() {
        let imm_off = offs.immediate_offset();
        let imm_size = offs.immediate_size();
        let imm_rva = instr_rva.wrapping_add(imm_off as u32);
        let relocated = pe.has_reloc_in(imm_rva, imm_size as u32);
        let abs_ptr_64 = imm_size == 8 && looks_like_va(pe, instr.immediate64());
        let mask_imm32 = opts.wildcard_imm32 && imm_size == 4 && !is_branch;
        if relocated || abs_ptr_64 || mask_imm32 {
            mask_range(imask, imm_off, imm_size);
        }
    }

    if offs.has_immediate2() {
        let imm_off = offs.immediate_offset2();
        let imm_size = offs.immediate_size2();
        let imm_rva = instr_rva.wrapping_add(imm_off as u32);
        if pe.has_reloc_in(imm_rva, imm_size as u32) {
            mask_range(imask, imm_off, imm_size);
        }
    }
}

fn mask_range(mask: &mut [bool], start: usize, len: usize) {
    let end = start.saturating_add(len).min(mask.len());
    for slot in mask.iter_mut().take(end).skip(start) {
        *slot = false;
    }
}

fn looks_like_va(pe: &PeImage, val: u64) -> bool {
    let base = pe.image_base;
    val >= base && val < base.saturating_add(0x4000_0000)
}
