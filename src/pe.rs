use goblin::pe::section_table::IMAGE_SCN_MEM_EXECUTE;
use goblin::pe::PE;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

const RELOC_DIR_HIGHLOW: u16 = 3;
const RELOC_DIR_DIR64: u16 = 10;

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub va: u32,
    pub vsize: u32,
    pub raw_ptr: usize,
    pub raw_size: usize,
    pub executable: bool,
}

impl Section {
    pub fn mapped_size(&self) -> usize {
        let vs = self.vsize as usize;
        if vs == 0 {
            self.raw_size
        } else {
            self.raw_size.min(vs)
        }
    }

    pub fn contains_rva(&self, rva: u32) -> bool {
        let end = self.va.saturating_add(self.mapped_size() as u32);
        rva >= self.va && rva < end
    }
}

#[derive(Debug, Clone)]
pub struct ExportSym {
    pub name: String,
    pub rva: u32,
}

pub struct PeImage {
    pub bytes: Vec<u8>,
    pub is_64: bool,
    pub image_base: u64,
    pub sections: Vec<Section>,
    pub relocs: HashSet<u32>,
    /// Sorted PE64 `.pdata` RUNTIME_FUNCTION ranges `(begin_rva, end_rva)`.
    pub functions: Vec<(u32, u32)>,
    pub exports: Vec<ExportSym>,
}

impl PeImage {
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        Self::parse(bytes).map_err(|e| format!("failed to parse PE {}: {e}", path.display()))
    }

    pub fn parse(bytes: Vec<u8>) -> Result<Self, String> {
        let pe = PE::parse(&bytes).map_err(|e| e.to_string())?;
        let is_64 = pe.is_64;
        let image_base = pe.image_base as u64;

        let mut sections = Vec::with_capacity(pe.sections.len());
        for s in &pe.sections {
            let name = s.name().unwrap_or("").trim_end_matches('\0').to_string();
            let raw_ptr = s.pointer_to_raw_data as usize;
            let raw_size = s.size_of_raw_data as usize;
            let clamped = if raw_ptr >= bytes.len() {
                0
            } else {
                raw_size.min(bytes.len() - raw_ptr)
            };
            sections.push(Section {
                name,
                va: s.virtual_address,
                vsize: s.virtual_size,
                raw_ptr,
                raw_size: clamped,
                executable: (s.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0,
            });
        }

        let reloc_dir = pe
            .header
            .optional_header
            .and_then(|oh| oh.data_directories.get_base_relocation_table().copied())
            .filter(|dd| dd.virtual_address != 0 && dd.size >= 8);
        let pdata_dir = if is_64 {
            pe.header
                .optional_header
                .and_then(|oh| oh.data_directories.get_exception_table().copied())
                .filter(|dd| dd.virtual_address != 0 && dd.size >= 12)
        } else {
            None
        };

        let mut exports = Vec::new();
        for exp in &pe.exports {
            if let Some(name) = exp.name {
                if !name.is_empty() {
                    let rva = exp.rva as u32;
                    if sections.iter().any(|s| s.executable && s.contains_rva(rva)) {
                        exports.push(ExportSym {
                            name: name.to_string(),
                            rva,
                        });
                    }
                }
            }
        }
        exports.sort_by_key(|e| e.rva);

        let mut img = Self {
            bytes,
            is_64,
            image_base,
            sections,
            relocs: HashSet::new(),
            functions: Vec::new(),
            exports,
        };

        if let Some(dd) = reloc_dir {
            img.parse_relocs(dd.virtual_address, dd.size as usize);
        }
        if let Some(dd) = pdata_dir {
            img.parse_pdata(dd.virtual_address, dd.size as usize);
        }

        Ok(img)
    }

    pub fn bitness(&self) -> u32 {
        if self.is_64 {
            64
        } else {
            32
        }
    }

    pub fn section_for_rva(&self, rva: u32) -> Option<&Section> {
        self.sections.iter().find(|s| s.contains_rva(rva))
    }

    pub fn section_by_name(&self, name: &str) -> Option<&Section> {
        self.sections
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
    }

    pub fn section_slice<'a>(&'a self, sec: &Section) -> &'a [u8] {
        let len = sec.mapped_size();
        let end = sec.raw_ptr.saturating_add(len).min(self.bytes.len());
        if sec.raw_ptr >= end {
            &[]
        } else {
            &self.bytes[sec.raw_ptr..end]
        }
    }

    pub fn exec_sections(&self) -> impl Iterator<Item = &Section> {
        self.sections
            .iter()
            .filter(|s| s.executable && s.mapped_size() > 0)
    }

    pub fn target_sections<'a>(&'a self, filter: Option<&str>) -> Result<Vec<&'a Section>, String> {
        if let Some(name) = filter {
            let sec = self
                .section_by_name(name)
                .ok_or_else(|| format!("section not found: {name}"))?;
            Ok(vec![sec])
        } else {
            let secs: Vec<&Section> = self.exec_sections().collect();
            if secs.is_empty() {
                return Err("no executable sections found in PE".to_string());
            }
            Ok(secs)
        }
    }

    pub fn read_rva(&self, rva: u32, len: usize) -> Option<&[u8]> {
        let sec = self.section_for_rva(rva)?;
        let rel = (rva - sec.va) as usize;
        let data = self.section_slice(sec);
        let end = rel.checked_add(len)?;
        data.get(rel..end)
    }

    pub fn read_rva_from(&self, rva: u32, max_len: usize) -> Option<&[u8]> {
        let sec = self.section_for_rva(rva)?;
        let rel = (rva - sec.va) as usize;
        let data = self.section_slice(sec);
        if rel >= data.len() {
            return None;
        }
        let end = rel.saturating_add(max_len).min(data.len());
        Some(&data[rel..end])
    }

    pub fn has_reloc_in(&self, start_rva: u32, len: u32) -> bool {
        if self.relocs.is_empty() {
            return false;
        }
        (start_rva..start_rva.saturating_add(len)).any(|r| self.relocs.contains(&r))
    }

    pub fn function_bounds(&self, rva: u32) -> Option<(u32, u32)> {
        if self.functions.is_empty() {
            return None;
        }
        let idx = self.functions.partition_point(|&(b, _)| b <= rva);
        if idx == 0 {
            return None;
        }
        let (begin, end) = self.functions[idx - 1];
        if rva >= begin && rva < end {
            Some((begin, end))
        } else {
            None
        }
    }

    pub fn is_func_entry(&self, rva: u32) -> bool {
        self.function_bounds(rva).is_some_and(|(b, _)| b == rva)
    }

    /// Reads a printable ASCII or UTF-16LE string at `rva` (non-executable sections only).
    pub fn read_string_at(&self, rva: u32, min_len: usize, max_len: usize) -> Option<String> {
        let sec = self.section_for_rva(rva)?;
        if sec.executable {
            return None;
        }
        let rel = (rva - sec.va) as usize;
        let data = self.section_slice(sec);
        if rel >= data.len() {
            return None;
        }
        let slice = &data[rel..data.len().min(rel + max_len * 2 + 2)];

        // Try ASCII first.
        let mut ascii = Vec::new();
        for &b in slice.iter().take(max_len) {
            if b == 0 {
                break;
            }
            if is_printable_ascii(b) {
                ascii.push(b);
            } else {
                ascii.clear();
                break;
            }
        }
        if ascii.len() >= min_len {
            return String::from_utf8(ascii).ok();
        }

        // Fall back to UTF-16LE (ASCII-range code units).
        let mut wide = Vec::new();
        for pair in slice.chunks_exact(2).take(max_len) {
            let ch = u16::from_le_bytes([pair[0], pair[1]]);
            if ch == 0 {
                break;
            }
            if ch < 0x80 && is_printable_ascii(ch as u8) {
                wide.push(ch as u8);
            } else {
                wide.clear();
                break;
            }
        }
        if wide.len() >= min_len {
            return String::from_utf8(wide).ok();
        }
        None
    }

    fn parse_relocs(&mut self, dir_rva: u32, dir_size: usize) {
        let Some(data) = self.read_rva(dir_rva, dir_size) else {
            return;
        };
        let mut parsed = Vec::new();
        let mut off = 0usize;
        while off + 8 <= data.len() {
            let page_rva = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
            let block_size =
                u32::from_le_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]])
                    as usize;
            if block_size < 8 || off + block_size > data.len() {
                break;
            }
            let entries = &data[off + 8..off + block_size];
            for pair in entries.chunks_exact(2) {
                let entry = u16::from_le_bytes([pair[0], pair[1]]);
                let typ = entry >> 12;
                let rva_off = (entry & 0x0FFF) as u32;
                if typ == RELOC_DIR_DIR64 || typ == RELOC_DIR_HIGHLOW {
                    parsed.push(page_rva.wrapping_add(rva_off));
                }
            }
            off += block_size;
        }
        self.relocs.extend(parsed);
    }

    fn parse_pdata(&mut self, dir_rva: u32, dir_size: usize) {
        let Some(data) = self.read_rva(dir_rva, dir_size) else {
            return;
        };
        let mut funcs = Vec::with_capacity(data.len() / 12);
        for chunk in data.chunks_exact(12) {
            let begin = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let end = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            if begin != 0 && end > begin && self.section_for_rva(begin).is_some_and(|s| s.executable)
            {
                funcs.push((begin, end));
            }
        }
        funcs.sort_unstable_by_key(|&(b, e)| (b, e));
        funcs.dedup();
        self.functions = funcs;
    }
}

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r'
}
