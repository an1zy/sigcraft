use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(default)]
    pub sig: Vec<SigEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigEntry {
    pub name: String,
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rva: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl SigFile {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        toml::from_str(&raw).map_err(|e| format!("failed to parse {}: {e}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let mut out = String::new();
        if let Some(fmt) = &self.format {
            out.push_str(&format!("format = \"{}\"\n\n", escape_toml(fmt)));
        }
        for (i, s) in self.sig.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            out.push_str("[[sig]]\n");
            out.push_str(&format!("name = \"{}\"\n", escape_toml(&s.name)));
            out.push_str(&format!("pattern = \"{}\"\n", escape_toml(&s.pattern)));
            if let Some(rva) = &s.rva {
                out.push_str(&format!("rva = \"{}\"\n", escape_toml(rva)));
            }
            if let Some(sec) = &s.section {
                out.push_str(&format!("section = \"{}\"\n", escape_toml(sec)));
            }
            if let Some(note) = &s.note {
                out.push_str(&format!("note = \"{}\"\n", escape_toml(note)));
            }
        }
        fs::write(path, out).map_err(|e| format!("failed to write {}: {e}", path.display()))
    }
}

pub fn parse_hex_or_dec(s: &str) -> Result<u32, String> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hex value: {s}"))
    } else {
        t.parse::<u32>()
            .map_err(|_| format!("invalid number (use 0x... for hex): {s}"))
    }
}

pub fn fmt_signed_hex(delta: i64) -> String {
    if delta >= 0 {
        format!("+0x{delta:X}")
    } else {
        format!("-0x{:X}", delta.unsigned_abs())
    }
}

fn escape_toml(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
