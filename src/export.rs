use std::fs;
use std::path::Path;

pub fn write_ida_script(path: &Path, items: &[(u32, String)]) -> Result<(), String> {
    let mut out = String::from("import ida_name\nimport idaapi\n\nbase = idaapi.get_imagebase()\nfor rva, name in [\n");
    for (rva, name) in items {
        let escaped = name.replace('\\', "\\\\").replace('"', "\\\"");
        out.push_str(&format!("    (0x{rva:X}, \"{escaped}\"),\n"));
    }
    out.push_str("]:\n    ida_name.set_name(base + rva, name, ida_name.SN_NOWARN | ida_name.SN_FORCE)\n");
    fs::write(path, out).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

pub fn write_x64dbg_labels(path: &Path, module: &str, items: &[(u32, String)]) -> Result<(), String> {
    let module_lc = module.to_ascii_lowercase();
    let labels: Vec<serde_json::Value> = items
        .iter()
        .map(|(rva, name)| {
            serde_json::json!({
                "text": name,
                "manual": true,
                "module": module_lc,
                "address": format!("0x{rva:X}"),
            })
        })
        .collect();
    let doc = serde_json::json!({ "labels": labels });
    let raw = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    fs::write(path, format!("{raw}\n"))
        .map_err(|e| format!("failed to write {}: {e}", path.display()))
}

pub fn module_name_from_path(pe_path: &Path) -> String {
    pe_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("module.dll")
        .to_string()
}
