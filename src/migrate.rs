use crate::pattern::{Pattern, SigFormat};
use crate::pe::{PeImage, Section};
use crate::sigmake::{generate_signature, MakeOptions};
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind};
use std::collections::{HashMap, HashSet};

const WINDOW_FORWARD_INS: usize = 24;
const WINDOW_BACK_BYTES: usize = 32;
const NGRAM_LEN: usize = 4;
const MAX_POSTING_LEN: usize = 64;
const MAX_CANDIDATES: usize = 96;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct InsnToken {
    mnemonic: Mnemonic,
    op0: u8,
    op1: u8,
    op_count: u8,
}

impl InsnToken {
    fn from_instr(ins: &Instruction) -> Self {
        let op_count = ins.op_count() as u8;
        let op0 = if op_count > 0 {
            op_kind_bucket(ins.op_kind(0))
        } else {
            0xFF
        };
        let op1 = if op_count > 1 {
            op_kind_bucket(ins.op_kind(1))
        } else {
            0xFF
        };
        Self {
            mnemonic: ins.mnemonic(),
            op0,
            op1,
            op_count,
        }
    }

    fn key(self) -> u64 {
        (self.mnemonic as u64)
            | ((self.op0 as u64) << 16)
            | ((self.op1 as u64) << 24)
            | ((self.op_count as u64) << 32)
    }
}

fn op_kind_bucket(k: OpKind) -> u8 {
    match k {
        OpKind::Register => 1,
        OpKind::Memory => 2,
        OpKind::Immediate8
        | OpKind::Immediate8_2nd
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate32to64
        | OpKind::Immediate64 => 3,
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => 4,
        _ => 5,
    }
}

fn ngram_hash(tokens: &[InsnToken]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for t in tokens {
        h ^= t.key();
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub struct ExecIndex<'a> {
    pub pe: &'a PeImage,
    pub sections: Vec<&'a Section>,
    /// Linear decoded streams per executable section.
    streams: Vec<SectionStream>,
    /// Inverted index: n-gram hash -> (stream_idx, token_idx).
    ngrams: HashMap<u64, Vec<(u16, u32)>>,
    /// Referenced string text -> sites referencing it (rva).
    string_xrefs: HashMap<String, Vec<u32>>,
}

struct SectionStream {
    rvas: Vec<u32>,
    tokens: Vec<InsnToken>,
}

impl<'a> ExecIndex<'a> {
    pub fn build(pe: &'a PeImage, sections: Vec<&'a Section>) -> Self {
        let mut streams = Vec::with_capacity(sections.len());
        let mut ngrams: HashMap<u64, Vec<(u16, u32)>> = HashMap::new();
        let mut string_xrefs: HashMap<String, Vec<u32>> = HashMap::new();

        for (s_idx, sec) in sections.iter().enumerate() {
            let data = pe.section_slice(sec);
            let mut decoder = Decoder::with_ip(pe.bitness(), data, sec.va as u64, DecoderOptions::NONE);
            let mut ins = Instruction::default();
            let mut rvas = Vec::new();
            let mut tokens = Vec::new();

            while decoder.can_decode() {
                decoder.decode_out(&mut ins);
                if ins.is_invalid() {
                    continue;
                }
                let rva = ins.ip() as u32;
                rvas.push(rva);
                tokens.push(InsnToken::from_instr(&ins));

                if ins.is_ip_rel_memory_operand() {
                    let target = ins.ip_rel_memory_address();
                    if let Ok(trva) = u32::try_from(target) {
                        if let Some(s) = pe.read_string_at(trva, 5, 64) {
                            let list = string_xrefs.entry(s).or_default();
                            if list.len() < 16 {
                                list.push(rva);
                            }
                        }
                    }
                }
            }

            if tokens.len() >= NGRAM_LEN && s_idx < u16::MAX as usize {
                for i in 0..=tokens.len() - NGRAM_LEN {
                    // Skip padding runs like `int3; int3; int3; int3` or `nop; nop; nop; nop`.
                    let t0 = tokens[i].mnemonic;
                    if matches!(t0, Mnemonic::Int3 | Mnemonic::Nop | Mnemonic::Add)
                        && tokens[i..i + NGRAM_LEN].iter().all(|t| t.mnemonic == t0)
                    {
                        continue;
                    }
                    let h = ngram_hash(&tokens[i..i + NGRAM_LEN]);
                    let entry = ngrams.entry(h).or_default();
                    if entry.len() <= MAX_POSTING_LEN {
                        entry.push((s_idx as u16, i as u32));
                    }
                }
            }

            streams.push(SectionStream { rvas, tokens });
        }

        // Drop overly noisy n-grams so candidate ranking stays fast and sharp.
        ngrams.retain(|_, v| v.len() <= MAX_POSTING_LEN);

        Self {
            pe,
            sections,
            streams,
            ngrams,
            string_xrefs,
        }
    }

    fn locate_stream_pos(&self, target_rva: u32) -> Option<(usize, usize)> {
        for (si, st) in self.streams.iter().enumerate() {
            if let Ok(idx) = st.rvas.binary_search(&target_rva) {
                return Some((si, idx));
            }
        }
        None
    }
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub rva: u32,
    pub score: f64,
    pub str_hits: usize,
    pub section: String,
}

#[derive(Debug, Clone)]
pub struct MigrationOutcome {
    pub status: MigrationStatus,
    pub old_rva: Option<u32>,
    pub new_rva: Option<u32>,
    pub new_pattern: Option<String>,
    pub confidence: f64,
    pub candidates: Vec<Candidate>,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationStatus {
    Ok,
    Fixed,
    Check,
    Lost,
}

pub fn migrate_entry(
    old_pe: &PeImage,
    old_secs: &[&Section],
    new_idx: &ExecIndex<'_>,
    old_pattern: &Pattern,
    declared_rva: Option<u32>,
    fmt: SigFormat,
    min_score: f64,
    make_opts: &MakeOptions,
) -> MigrationOutcome {
    // 1. Check old PE to anchor the exact RVA.
    let old_hits = old_pattern.scan_sections(old_pe, old_secs, Some(4));
    let old_rva = match (old_hits.len(), declared_rva) {
        (1, _) => Some(old_hits[0].rva),
        (_, Some(r)) if old_pe.section_for_rva(r).is_some() => Some(r),
        (n, None) if n > 1 => Some(old_hits[0].rva),
        _ => None,
    };

    // 2. Check if pattern still resolves uniquely in new PE.
    let new_hits = old_pattern.scan_sections(new_idx.pe, &new_idx.sections, Some(32));
    if new_hits.len() == 1 {
        return MigrationOutcome {
            status: MigrationStatus::Ok,
            old_rva,
            new_rva: Some(new_hits[0].rva),
            new_pattern: None,
            confidence: 1.0,
            candidates: Vec::new(),
            reason: "unique match".to_string(),
        };
    }

    let Some(old_rva) = old_rva else {
        return MigrationOutcome {
            status: MigrationStatus::Lost,
            old_rva: None,
            new_rva: None,
            new_pattern: None,
            confidence: 0.0,
            candidates: Vec::new(),
            reason: "pattern not found in old PE and no rva given".to_string(),
        };
    };

    // 3. Build instruction skeleton and string anchors from old PE around old_rva.
    let (old_tokens, old_strings) = extract_window(old_pe, old_rva);
    if old_tokens.len() < NGRAM_LEN {
        return MigrationOutcome {
            status: MigrationStatus::Lost,
            old_rva: Some(old_rva),
            new_rva: None,
            new_pattern: None,
            confidence: 0.0,
            candidates: Vec::new(),
            reason: "old window too short to relocate".to_string(),
        };
    }

    // 4. Gather candidate sites from n-gram votes + string xref anchors + DUP matches.
    let mut votes: HashMap<(u16, u32), f64> = HashMap::new();
    let max_offset = old_tokens.len() - NGRAM_LEN;
    for off in 0..=max_offset {
        let h = ngram_hash(&old_tokens[off..off + NGRAM_LEN]);
        if let Some(posts) = new_idx.ngrams.get(&h) {
            let idf_weight = 1.0 / (posts.len() as f64).sqrt();
            for &(si, ti) in posts {
                if ti >= off as u32 {
                    let start_ti = ti - off as u32;
                    *votes.entry((si, start_ti)).or_insert(0.0) += idf_weight;
                }
            }
        }
    }

    // Add string-anchored candidate starts (walk backwards up to WINDOW_FORWARD_INS).
    for s in &old_strings {
        if let Some(sites) = new_idx.string_xrefs.get(s) {
            for &site_rva in sites {
                if let Some((si, ti)) = new_idx.locate_stream_pos(site_rva) {
                    let st = &new_idx.streams[si];
                    let back_lo = ti.saturating_sub(WINDOW_FORWARD_INS);
                    let mut best_local: Option<(usize, f64)> = None;
                    for cand_ti in back_lo..=ti {
                        let sim = window_similarity(&old_tokens, &st.tokens[cand_ti..]);
                        if best_local.is_none_or(|(_, bs)| sim > bs) {
                            best_local = Some((cand_ti, sim));
                        }
                    }
                    if let Some((cand_ti, sim)) = best_local {
                        if sim >= 0.25 {
                            *votes.entry((si as u16, cand_ti as u32)).or_insert(0.0) += 2.0 * sim;
                        }
                    }
                }
            }
        }
    }

    // If pattern matched multiple times in new PE (DUP), always score those exact RVAs too.
    if new_hits.len() > 1 {
        for hit in &new_hits {
            if let Some((si, ti)) = new_idx.locate_stream_pos(hit.rva) {
                *votes.entry((si as u16, ti as u32)).or_insert(0.0) += 1.5;
            }
        }
    }

    let mut top_keys: Vec<((u16, u32), f64)> = votes.into_iter().collect();
    top_keys.sort_by(|a, b| b.1.total_cmp(&a.1));
    top_keys.truncate(MAX_CANDIDATES);

    let old_is_entry = old_pe.is_func_entry(old_rva);
    let mut scored: Vec<Candidate> = Vec::new();
    let old_total_exec = old_pe.exec_sections().map(|s| s.mapped_size()).sum::<usize>().max(1) as f64;
    let new_total_exec = new_idx.sections.iter().map(|s| s.mapped_size()).sum::<usize>().max(1) as f64;

    for ((si, ti), _) in top_keys {
        let st = &new_idx.streams[si as usize];
        let ti = ti as usize;
        if ti >= st.tokens.len() || ti >= st.rvas.len() {
            continue;
        }
        let mut cand_rva = st.rvas[ti];
        let mut cand_ti = ti;
        if old_is_entry {
            if let Some((fn_begin, _)) = new_idx.pe.function_bounds(cand_rva) {
                if cand_rva != fn_begin && cand_rva.saturating_sub(fn_begin) <= 12 {
                    if let Some((nsi, nti)) = new_idx.locate_stream_pos(fn_begin) {
                        if nsi == si as usize {
                            let snapped_sim =
                                window_similarity(&old_tokens, &new_idx.streams[nsi].tokens[nti..]);
                            let raw_sim = window_similarity(&old_tokens, &st.tokens[ti..]);
                            if snapped_sim + 0.05 >= raw_sim {
                                cand_rva = fn_begin;
                                cand_ti = nti;
                            }
                        }
                    }
                }
            }
        }
        let tok_sim = window_similarity(&old_tokens, &st.tokens[cand_ti..]);
        let str_hits = count_shared_strings(&old_strings, new_idx.pe, cand_rva);
        let str_bonus = if old_strings.is_empty() {
            0.0
        } else {
            0.22 * (str_hits as f64 / old_strings.len() as f64)
        };
        let entry_bonus = if old_is_entry && new_idx.pe.is_func_entry(cand_rva) {
            0.04
        } else {
            0.0
        };
        let pos_old = (old_rva as f64 / old_total_exec).clamp(0.0, 1.0);
        let pos_new = (cand_rva as f64 / new_total_exec).clamp(0.0, 1.0);
        let pos_bonus = 0.03 * (1.0 - (pos_old - pos_new).abs());
        let score = (tok_sim * 0.88 + str_bonus + entry_bonus + pos_bonus).min(1.0);

        scored.push(Candidate {
            rva: cand_rva,
            score,
            str_hits,
            section: new_idx.sections[si as usize].name.clone(),
        });
    }

    scored.sort_by(|a, b| b.score.total_cmp(&a.score));
    // Deduplicate nearby RVAs within 4 bytes keeping best score.
    let mut dedup: Vec<Candidate> = Vec::new();
    for c in scored {
        if dedup.iter().all(|d| d.rva.abs_diff(c.rva) > 4) {
            dedup.push(c);
        }
        if dedup.len() >= 5 {
            break;
        }
    }

    let Some(best) = dedup.first().cloned() else {
        return MigrationOutcome {
            status: MigrationStatus::Lost,
            old_rva: Some(old_rva),
            new_rva: None,
            new_pattern: None,
            confidence: 0.0,
            candidates: Vec::new(),
            reason: "no similar instruction window found".to_string(),
        };
    };

    let runner_up_gap = dedup
        .get(1)
        .map(|s| best.score - s.score)
        .unwrap_or(1.0);

    // If best clears threshold and is clearly ahead of runner-up, synthesize a fresh unique pattern.
    let gen = generate_signature(new_idx.pe, best.rva, &new_idx.sections, make_opts).ok();
    let new_pat_str = gen
        .as_ref()
        .filter(|g| g.unique)
        .map(|g| g.pattern.format(fmt));

    if best.score >= min_score && (runner_up_gap >= 0.04 || best.score >= 0.92) {
        if let Some(pat_str) = new_pat_str {
            let pdata_tag = if old_is_entry && new_idx.pe.is_func_entry(best.rva) {
                ", .pdata"
            } else {
                ""
            };
            let reason = if new_hits.len() > 1 {
                let cnt = if new_hits.len() >= 32 {
                    "32+".to_string()
                } else {
                    new_hits.len().to_string()
                };
                format!("was DUP ({cnt}), relocated via skeleton{pdata_tag}")
            } else if best.str_hits > 0 {
                format!("relocated (str anchors: {}{pdata_tag})", best.str_hits)
            } else {
                format!("relocated via opcode skeleton{pdata_tag}")
            };
            return MigrationOutcome {
                status: MigrationStatus::Fixed,
                old_rva: Some(old_rva),
                new_rva: Some(best.rva),
                new_pattern: Some(pat_str),
                confidence: best.score,
                candidates: dedup,
                reason,
            };
        }
    }

    let reason = if best.score < min_score {
        format!("low confidence ({:.0}%)", best.score * 100.0)
    } else if runner_up_gap < 0.04 {
        "ambiguous top candidates".to_string()
    } else {
        "could not synthesize unique signature".to_string()
    };

    MigrationOutcome {
        status: MigrationStatus::Check,
        old_rva: Some(old_rva),
        new_rva: Some(best.rva),
        new_pattern: new_pat_str,
        confidence: best.score,
        candidates: dedup,
        reason,
    }
}

fn extract_window(pe: &PeImage, rva: u32) -> (Vec<InsnToken>, Vec<String>) {
    let mut tokens = Vec::new();
    let mut strings = Vec::new();
    let mut seen_str = HashSet::new();

    // Grab up to 24 forward instructions from rva (enough to survive partial edits).
    let Some(data) = pe.read_rva_from(rva, 256 + WINDOW_BACK_BYTES) else {
        return (tokens, strings);
    };
    let mut decoder = Decoder::with_ip(pe.bitness(), data, rva as u64, DecoderOptions::NONE);
    let mut ins = Instruction::default();
    while decoder.can_decode() && tokens.len() < WINDOW_FORWARD_INS {
        decoder.decode_out(&mut ins);
        if ins.is_invalid() {
            break;
        }
        tokens.push(InsnToken::from_instr(&ins));
        if ins.is_ip_rel_memory_operand() {
            if let Ok(trva) = u32::try_from(ins.ip_rel_memory_address()) {
                if let Some(s) = pe.read_string_at(trva, 5, 64) {
                    if seen_str.insert(s.clone()) {
                        strings.push(s);
                    }
                }
            }
        }
    }
    (tokens, strings)
}

fn count_shared_strings(expected: &[String], pe: &PeImage, rva: u32) -> usize {
    if expected.is_empty() {
        return 0;
    }
    let Some(data) = pe.read_rva_from(rva, 256) else {
        return 0;
    };
    let mut found = HashSet::new();
    let mut decoder = Decoder::with_ip(pe.bitness(), data, rva as u64, DecoderOptions::NONE);
    let mut ins = Instruction::default();
    let mut n = 0usize;
    while decoder.can_decode() && n < WINDOW_FORWARD_INS + 6 {
        decoder.decode_out(&mut ins);
        if ins.is_invalid() {
            break;
        }
        if ins.is_ip_rel_memory_operand() {
            if let Ok(trva) = u32::try_from(ins.ip_rel_memory_address()) {
                if let Some(s) = pe.read_string_at(trva, 5, 64) {
                    found.insert(s);
                }
            }
        }
        n += 1;
    }
    expected.iter().filter(|s| found.contains(*s)).count()
}

/// Blend of exact prefix/positional match and LCS similarity on normalized instruction tokens.
/// Resilient to inserted/removed instructions and retargeted branches/offsets.
fn window_similarity(old: &[InsnToken], cand: &[InsnToken]) -> f64 {
    let n = old.len();
    let m = cand.len().min(n + 8);
    if n == 0 || m == 0 {
        return 0.0;
    }
    let cand = &cand[..m];

    // Positional agreement (weighted heavier near the start).
    let common = n.min(m);
    let mut pos_w = 0.0;
    let mut pos_max = 0.0;
    for i in 0..common {
        let w = if i < 8 { 1.4 } else { 1.0 };
        pos_max += w;
        if old[i] == cand[i] {
            pos_w += w;
        } else if old[i].mnemonic == cand[i].mnemonic {
            pos_w += w * 0.45;
        }
    }
    let pos_score = if pos_max > 0.0 { pos_w / pos_max } else { 0.0 };

    // LCS over mnemonic+op_count tokens (handles inserted instructions cleanly).
    let mut dp = vec![0u16; m + 1];
    for &ot in old {
        let mut prev = 0u16;
        for (j, &ct) in cand.iter().enumerate() {
            let cur = dp[j + 1];
            if ot == ct {
                dp[j + 1] = prev + 2;
            } else if ot.mnemonic == ct.mnemonic && ot.op_count == ct.op_count {
                dp[j + 1] = dp[j + 1].max(dp[j]).max(prev + 1);
            } else {
                dp[j + 1] = dp[j + 1].max(dp[j]);
            }
            prev = cur;
        }
    }
    let lcs_score = (dp[m] as f64) / ((n * 2) as f64);

    // First-instruction mnemonic anchor boosts exact function-entry alignment.
    let head_bonus = if old[0] == cand[0] {
        0.08
    } else if old[0].mnemonic == cand[0].mnemonic {
        0.03
    } else {
        0.0
    };

    (0.42 * pos_score + 0.58 * lcs_score + head_bonus).min(1.0)
}
