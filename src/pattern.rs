use crate::pe::{PeImage, Section};
use clap::ValueEnum;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SigFormat {
    Ida,
    X64dbg,
    Cpp,
    Rust,
}

impl SigFormat {
    pub fn parse_opt(s: Option<&str>) -> Self {
        match s.map(|v| v.to_ascii_lowercase()).as_deref() {
            Some("x64dbg") => Self::X64dbg,
            Some("cpp") | Some("c") | Some("code") => Self::Cpp,
            Some("rust") | Some("rs") => Self::Rust,
            _ => Self::Ida,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ida => "ida",
            Self::X64dbg => "x64dbg",
            Self::Cpp => "cpp",
            Self::Rust => "rust",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    pub bytes: Vec<u8>,
    pub mask: Vec<bool>,
}

#[derive(Debug, Clone)]
pub struct MatchHit {
    pub section: String,
    pub rva: u32,
    pub va: u64,
    pub file_offset: usize,
}

impl Pattern {
    pub fn from_masked(bytes: Vec<u8>, mask: Vec<bool>) -> Self {
        debug_assert_eq!(bytes.len(), mask.len());
        Self { bytes, mask }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn wildcard_count(&self) -> usize {
        self.mask.iter().filter(|&&m| !m).count()
    }

    pub fn trim_trailing_wildcards(&mut self) {
        while self.mask.last() == Some(&false) {
            self.bytes.pop();
            self.mask.pop();
        }
    }

    /// Parses IDA (`48 8B ? ?`), x64dbg (`48 8B ?? ??`), hex without spaces,
    /// or escaped C byte strings (`\x48\x8B\x00` with optional mask arg via `|xxxx?`).
    pub fn parse(input: &str) -> Result<Self, String> {
        let s = input.trim();
        if s.is_empty() {
            return Err("empty pattern".to_string());
        }

        if s.contains("\\x") {
            return Self::parse_escaped(s);
        }

        // Token-based: IDA / x64dbg / comma-separated hex.
        if s.contains(' ') || s.contains('\t') || s.contains(',') {
            let mut bytes = Vec::new();
            let mut mask = Vec::new();
            for tok in s.split(|c: char| c.is_ascii_whitespace() || c == ',') {
                if tok.is_empty() {
                    continue;
                }
                let tok = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")).unwrap_or(tok);
                if tok == "?" || tok == "??" || tok == "*" || tok == "**" {
                    bytes.push(0);
                    mask.push(false);
                } else if tok.len() == 2 {
                    let b = u8::from_str_radix(tok, 16)
                        .map_err(|_| format!("invalid byte token: '{tok}'"))?;
                    bytes.push(b);
                    mask.push(true);
                } else {
                    return Err(format!("invalid pattern token: '{tok}'"));
                }
            }
            return Self::finalize(bytes, mask);
        }

        // Compact hex string like `48895C24??57`
        if s.len() % 2 != 0 {
            return Err(format!("compact pattern has odd length: '{s}'"));
        }
        let mut bytes = Vec::with_capacity(s.len() / 2);
        let mut mask = Vec::with_capacity(s.len() / 2);
        for chunk in s.as_bytes().chunks_exact(2) {
            let pair = std::str::from_utf8(chunk).map_err(|_| "non-utf8 pattern".to_string())?;
            if pair == "??" || pair == "**" {
                bytes.push(0);
                mask.push(false);
            } else {
                let b = u8::from_str_radix(pair, 16)
                    .map_err(|_| format!("invalid byte pair: '{pair}'"))?;
                bytes.push(b);
                mask.push(true);
            }
        }
        Self::finalize(bytes, mask)
    }

    fn parse_escaped(s: &str) -> Result<Self, String> {
        let (hex_part, mask_part) = match s.split_once('|') {
            Some((h, m)) => (h.trim(), Some(m.trim())),
            None => (s, None),
        };
        let mut bytes = Vec::new();
        let mut raw = hex_part.as_bytes();
        while !raw.is_empty() {
            if raw.len() >= 4 && raw[0] == b'\\' && (raw[1] == b'x' || raw[1] == b'X') {
                let pair = std::str::from_utf8(&raw[2..4]).map_err(|_| "invalid escape".to_string())?;
                let b = u8::from_str_radix(pair, 16)
                    .map_err(|_| format!("invalid \\x escape: '\\x{pair}'"))?;
                bytes.push(b);
                raw = &raw[4..];
            } else {
                return Err(format!("unexpected character in escaped pattern: '{s}'"));
            }
        }
        let mask = if let Some(m) = mask_part {
            if m.len() != bytes.len() {
                return Err(format!(
                    "mask length ({}) != byte length ({})",
                    m.len(),
                    bytes.len()
                ));
            }
            m.bytes()
                .map(|c| match c {
                    b'x' | b'X' => Ok(true),
                    b'?' => Ok(false),
                    _ => Err(format!("invalid mask char: '{}'", c as char)),
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            vec![true; bytes.len()]
        };
        Self::finalize(bytes, mask)
    }

    fn finalize(bytes: Vec<u8>, mask: Vec<bool>) -> Result<Self, String> {
        if bytes.is_empty() {
            return Err("pattern has no bytes".to_string());
        }
        if !mask.iter().any(|&m| m) {
            return Err("pattern cannot be all wildcards".to_string());
        }
        Ok(Self { bytes, mask })
    }

    pub fn format(&self, fmt: SigFormat) -> String {
        match fmt {
            SigFormat::Ida => self
                .bytes
                .iter()
                .zip(&self.mask)
                .map(|(&b, &m)| if m { format!("{b:02X}") } else { "?".to_string() })
                .collect::<Vec<_>>()
                .join(" "),
            SigFormat::X64dbg => self
                .bytes
                .iter()
                .zip(&self.mask)
                .map(|(&b, &m)| if m { format!("{b:02X}") } else { "??".to_string() })
                .collect::<Vec<_>>()
                .join(" "),
            SigFormat::Cpp => {
                let mut esc = String::with_capacity(self.len() * 4);
                let mut mask = String::with_capacity(self.len());
                for (&b, &m) in self.bytes.iter().zip(&self.mask) {
                    if m {
                        esc.push_str(&format!("\\x{b:02X}"));
                        mask.push('x');
                    } else {
                        esc.push_str("\\x00");
                        mask.push('?');
                    }
                }
                format!("\"{esc}\", \"{mask}\"")
            }
            SigFormat::Rust => {
                let vals = self
                    .bytes
                    .iter()
                    .zip(&self.mask)
                    .map(|(&b, &m)| {
                        if m {
                            format!("Some(0x{b:02X})")
                        } else {
                            "None".to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("&[{vals}]")
            }
        }
    }

    /// Scans `data` for matches and returns relative offsets (up to `limit` if set).
    pub fn scan_bytes(&self, data: &[u8], limit: Option<usize>) -> Vec<usize> {
        let mut hits = Vec::new();
        let plen = self.bytes.len();
        if plen == 0 || plen > data.len() {
            return hits;
        }
        let max_start = data.len() - plen;

        // Anchor on the first concrete byte for fast skip scanning.
        // Pick the rarest-looking fixed byte (non-0x00, non-0xCC, non-0x48 if possible).
        let anchor_idx = self
            .mask
            .iter()
            .enumerate()
            .filter(|(_, &m)| m)
            .min_by_key(|(i, _)| byte_commonness(self.bytes[*i]))
            .map(|(i, _)| i)
            .unwrap();
        let anchor_byte = self.bytes[anchor_idx];

        let mut search_from = anchor_idx;
        let search_end = max_start + anchor_idx;
        while search_from <= search_end {
            let Some(rel) = data[search_from..=search_end]
                .iter()
                .position(|&b| b == anchor_byte)
            else {
                break;
            };
            let pos = search_from + rel - anchor_idx;
            let mut matched = true;
            for i in 0..plen {
                if self.mask[i] && data[pos + i] != self.bytes[i] {
                    matched = false;
                    break;
                }
            }
            if matched {
                hits.push(pos);
                if let Some(lim) = limit {
                    if hits.len() >= lim {
                        break;
                    }
                }
            }
            search_from = pos + anchor_idx + 1;
        }
        hits
    }

    pub fn scan_sections(&self, pe: &PeImage, sections: &[&Section], limit: Option<usize>) -> Vec<MatchHit> {
        let mut out = Vec::new();
        for sec in sections {
            let rem = limit.map(|l| l.saturating_sub(out.len()));
            if rem == Some(0) {
                break;
            }
            let data = pe.section_slice(sec);
            for rel in self.scan_bytes(data, rem) {
                let rva = sec.va.wrapping_add(rel as u32);
                out.push(MatchHit {
                    section: sec.name.clone(),
                    rva,
                    va: pe.image_base.wrapping_add(rva as u64),
                    file_offset: sec.raw_ptr + rel,
                });
            }
        }
        out
    }

    pub fn count_in_sections(&self, pe: &PeImage, sections: &[&Section], stop_after: usize) -> usize {
        let mut count = 0usize;
        for sec in sections {
            let data = pe.section_slice(sec);
            count += self.scan_bytes(data, Some(stop_after.saturating_sub(count))).len();
            if count >= stop_after {
                break;
            }
        }
        count
    }
}

fn byte_commonness(b: u8) -> u8 {
    match b {
        0x00 => 255,
        0xCC | 0x90 => 250,
        0xFF => 240,
        0x48 | 0x8B | 0x89 => 200,
        0x24 | 0xE8 | 0xE9 => 180,
        _ => 10,
    }
}
