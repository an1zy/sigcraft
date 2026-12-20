mod config;
mod export;
mod migrate;
mod pattern;
mod pe;
mod sigmake;
#[cfg(test)]
mod tests;

use clap::{Parser, Subcommand};
use config::{fmt_signed_hex, parse_hex_or_dec, SigEntry, SigFile};
use export::{module_name_from_path, write_ida_script, write_x64dbg_labels};
use migrate::{migrate_entry, ExecIndex, MigrationStatus};
use pattern::{Pattern, SigFormat};
use pe::PeImage;
use serde::Serialize;
use sigmake::{generate_signature, MakeOptions};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "sigcraft", version, about = "PE signature checker, generator, and cross-build migrator")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
    /// Disable ANSI color output
    #[arg(long, global = true)]
    no_color: bool,
    /// Emit machine-readable JSON
    #[arg(long, global = true)]
    json: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a PE for a single byte pattern
    Scan {
        pe: PathBuf,
        pattern: String,
        #[arg(long)]
        section: Option<String>,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Generate the shortest unique signature at an RVA
    Make {
        pe: PathBuf,
        /// Target RVA (hex like 0x1234 or decimal)
        rva: String,
        #[arg(long, value_enum, default_value_t = SigFormat::Ida)]
        fmt: SigFormat,
        #[arg(long, default_value_t = 5)]
        min_bytes: usize,
        #[arg(long, default_value_t = 96)]
        max_bytes: usize,
        /// Wildcard stack displacements ([rsp+disp]/[rbp+disp])
        #[arg(long)]
        stack: bool,
        /// Wildcard non-branch 32-bit immediates
        #[arg(long)]
        imm32: bool,
        #[arg(long)]
        section: Option<String>,
    },
    /// Verify every entry in a signatures TOML file against a PE
    Check {
        pe: PathBuf,
        sigs: PathBuf,
        /// Write resolved labels as an IDAPython script
        #[arg(long)]
        ida: Option<PathBuf>,
        /// Write resolved labels as an x64dbg database JSON
        #[arg(long)]
        x64dbg: Option<PathBuf>,
    },
    /// Migrate signatures from an older PE build to a newer build
    Migrate {
        old_pe: PathBuf,
        new_pe: PathBuf,
        sigs: PathBuf,
        /// Write updated TOML to this path
        #[arg(long)]
        write: Option<PathBuf>,
        /// Write resolved labels as an IDAPython script
        #[arg(long)]
        ida: Option<PathBuf>,
        /// Write resolved labels as an x64dbg database JSON
        #[arg(long)]
        x64dbg: Option<PathBuf>,
        #[arg(long, value_enum)]
        fmt: Option<SigFormat>,
        #[arg(long, default_value_t = 0.60)]
        min_score: f64,
        #[arg(long, default_value_t = 5)]
        min_bytes: usize,
        #[arg(long, default_value_t = 96)]
        max_bytes: usize,
        #[arg(long)]
        stack: bool,
        #[arg(long)]
        imm32: bool,
    },
    /// Generate a starter sigs.toml (optionally seeded from PE exports)
    Init {
        out: PathBuf,
        #[arg(long)]
        from_exports: Option<PathBuf>,
        #[arg(long, default_value_t = 25)]
        limit: usize,
        #[arg(long, value_enum, default_value_t = SigFormat::Ida)]
        fmt: SigFormat,
    },
}

struct Palette {
    enabled: bool,
}

impl Palette {
    fn new(no_color: bool, json: bool) -> Self {
        let enabled = !no_color && !json && std::io::stdout().is_terminal();
        Self { enabled }
    }
    fn paint(&self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
    fn ok(&self, s: &str) -> String {
        self.paint("32", s)
    }
    fn warn(&self, s: &str) -> String {
        self.paint("33", s)
    }
    fn err(&self, s: &str) -> String {
        self.paint("31", s)
    }
    fn dim(&self, s: &str) -> String {
        self.paint("90", s)
    }
    fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let pal = Palette::new(cli.no_color, cli.json);
    match run(cli.cmd, cli.json, &pal) {
        Ok(code) => code,
        Err(e) => {
            if cli.json {
                println!("{}", serde_json::json!({ "error": e }));
            } else {
                eprintln!("error: {e}");
            }
            ExitCode::from(2)
        }
    }
}

fn run(cmd: Command, json: bool, pal: &Palette) -> Result<ExitCode, String> {
    match cmd {
        Command::Scan {
            pe,
            pattern,
            section,
            limit,
        } => {
            let img = PeImage::load(&pe)?;
            let pat = Pattern::parse(&pattern)?;
            let secs = img.target_sections(section.as_deref())?;
            let hits = pat.scan_sections(&img, &secs, Some(limit));

            if json {
                #[derive(Serialize)]
                struct Row<'a> {
                    section: &'a str,
                    rva: String,
                    va: String,
                    file_offset: String,
                }
                let rows: Vec<Row<'_>> = hits
                    .iter()
                    .map(|h| Row {
                        section: &h.section,
                        rva: format!("0x{:X}", h.rva),
                        va: format!("0x{:X}", h.va),
                        file_offset: format!("0x{:X}", h.file_offset),
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows).unwrap());
            } else if hits.is_empty() {
                println!("no matches");
            } else {
                for h in &hits {
                    println!(
                        "{:<8} rva=0x{:08X}  va=0x{:X}  off=0x{:X}",
                        h.section, h.rva, h.va, h.file_offset
                    );
                }
                let suffix = if hits.len() == limit { " (truncated)" } else { "" };
                println!("{}", pal.dim(&format!("{} match(es){suffix}", hits.len())));
            }
            Ok(if hits.is_empty() {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }

        Command::Make {
            pe,
            rva,
            fmt,
            min_bytes,
            max_bytes,
            stack,
            imm32,
            section,
        } => {
            let img = PeImage::load(&pe)?;
            let target_rva = parse_hex_or_dec(&rva)?;
            let secs = img.target_sections(section.as_deref())?;
            let opts = MakeOptions {
                min_bytes,
                max_bytes,
                wildcard_stack: stack,
                wildcard_imm32: imm32,
            };
            let res = generate_signature(&img, target_rva, &secs, &opts)?;
            let formatted = res.pattern.format(fmt);

            if json {
                let obj = serde_json::json!({
                    "rva": format!("0x{:X}", res.rva),
                    "section": res.section,
                    "format": fmt.as_str(),
                    "pattern": formatted,
                    "bytes": res.pattern.len(),
                    "wildcards": res.pattern.wildcard_count(),
                    "instructions": res.instructions,
                    "unique": res.unique,
                    "matches": res.matches,
                });
                println!("{}", serde_json::to_string_pretty(&obj).unwrap());
            } else {
                let status = if res.unique {
                    pal.ok("UNIQUE")
                } else {
                    pal.warn(&format!("DUP({})", res.matches))
                };
                println!(
                    "{status} {} rva=0x{:08X}  {}b ({}wc, {} ins)",
                    res.section,
                    res.rva,
                    res.pattern.len(),
                    res.pattern.wildcard_count(),
                    res.instructions
                );
                println!("{formatted}");
            }
            Ok(if res.unique {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }

        Command::Check {
            pe,
            sigs,
            ida,
            x64dbg,
        } => {
            let img = PeImage::load(&pe)?;
            let cfg = SigFile::load(&sigs)?;
            let default_secs = img.target_sections(None)?;

            #[derive(Serialize)]
            struct CheckRow {
                name: String,
                status: String,
                matches: usize,
                rva: Option<String>,
                delta: Option<String>,
                section: Option<String>,
                error: Option<String>,
            }

            let mut rows = Vec::with_capacity(cfg.sig.len());
            let mut resolved: Vec<(u32, String)> = Vec::new();
            let (mut ok, mut dup, mut miss) = (0usize, 0usize, 0usize);
            let name_w = cfg.sig.iter().map(|s| s.name.len()).max().unwrap_or(10).clamp(6, 36);

            for entry in &cfg.sig {
                let pat = match Pattern::parse(&entry.pattern) {
                    Ok(p) => p,
                    Err(e) => {
                        miss += 1;
                        if !json {
                            println!("{}  {:<name_w$}  bad pattern: {e}", pal.err("ERR "), entry.name);
                        }
                        rows.push(CheckRow {
                            name: entry.name.clone(),
                            status: "err".to_string(),
                            matches: 0,
                            rva: None,
                            delta: None,
                            section: None,
                            error: Some(e),
                        });
                        continue;
                    }
                };
                let secs = match entry.section.as_deref() {
                    Some(name) => img.target_sections(Some(name))?,
                    None => default_secs.clone(),
                };
                let hits = pat.scan_sections(&img, &secs, Some(16));
                let declared = entry.rva.as_deref().and_then(|s| parse_hex_or_dec(s).ok());

                match hits.len() {
                    1 => {
                        ok += 1;
                        let h = &hits[0];
                        resolved.push((h.rva, entry.name.clone()));
                        let delta = declared.map(|d| fmt_signed_hex(h.rva as i64 - d as i64));
                        if !json {
                            let dstr = delta.as_deref().unwrap_or("");
                            println!(
                                "{}  {:<name_w$}  rva=0x{:08X}  {:<8} {}",
                                pal.ok("OK  "),
                                entry.name,
                                h.rva,
                                h.section,
                                pal.dim(dstr)
                            );
                        }
                        rows.push(CheckRow {
                            name: entry.name.clone(),
                            status: "ok".to_string(),
                            matches: 1,
                            rva: Some(format!("0x{:X}", h.rva)),
                            delta,
                            section: Some(h.section.clone()),
                            error: None,
                        });
                    }
                    0 => {
                        miss += 1;
                        if !json {
                            println!(
                                "{}  {:<name_w$}  0 matches",
                                pal.err("MISS"),
                                entry.name
                            );
                        }
                        rows.push(CheckRow {
                            name: entry.name.clone(),
                            status: "miss".to_string(),
                            matches: 0,
                            rva: None,
                            delta: None,
                            section: None,
                            error: None,
                        });
                    }
                    n => {
                        dup += 1;
                        let firsts = hits
                            .iter()
                            .take(3)
                            .map(|h| format!("0x{:X}", h.rva))
                            .collect::<Vec<_>>()
                            .join(", ");
                        if !json {
                            println!(
                                "{}  {:<name_w$}  {} matches ({firsts})",
                                pal.warn("DUP "),
                                entry.name,
                                if n == 16 { "16+".to_string() } else { n.to_string() }
                            );
                        }
                        rows.push(CheckRow {
                            name: entry.name.clone(),
                            status: "dup".to_string(),
                            matches: n,
                            rva: Some(format!("0x{:X}", hits[0].rva)),
                            delta: None,
                            section: Some(hits[0].section.clone()),
                            error: None,
                        });
                    }
                }
            }

            if let Some(p) = &ida {
                write_ida_script(p, &resolved)?;
                if !json {
                    println!("{}", pal.dim(&format!("wrote {}", p.display())));
                }
            }
            if let Some(p) = &x64dbg {
                write_x64dbg_labels(p, &module_name_from_path(&pe), &resolved)?;
                if !json {
                    println!("{}", pal.dim(&format!("wrote {}", p.display())));
                }
            }

            if json {
                let obj = serde_json::json!({
                    "summary": { "ok": ok, "dup": dup, "miss": miss, "total": cfg.sig.len() },
                    "results": rows,
                });
                println!("{}", serde_json::to_string_pretty(&obj).unwrap());
            } else {
                println!(
                    "{}",
                    pal.dim(&format!(
                        "summary: {ok} ok, {dup} dup, {miss} miss (total {})",
                        cfg.sig.len()
                    ))
                );
            }

            Ok(if dup == 0 && miss == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }

        Command::Migrate {
            old_pe,
            new_pe,
            sigs,
            write,
            ida,
            x64dbg,
            fmt,
            min_score,
            min_bytes,
            max_bytes,
            stack,
            imm32,
        } => {
            let old_img = PeImage::load(&old_pe)?;
            let new_img = PeImage::load(&new_pe)?;
            let mut cfg = SigFile::load(&sigs)?;
            let out_fmt = fmt.unwrap_or_else(|| SigFormat::parse_opt(cfg.format.as_deref()));

            let old_secs = old_img.target_sections(None)?;
            let new_secs = new_img.target_sections(None)?;
            let new_idx = ExecIndex::build(&new_img, new_secs);
            let make_opts = MakeOptions {
                min_bytes,
                max_bytes,
                wildcard_stack: stack,
                wildcard_imm32: imm32,
            };

            #[derive(Serialize)]
            struct MigRow {
                name: String,
                status: String,
                confidence: f64,
                old_rva: Option<String>,
                new_rva: Option<String>,
                delta: Option<String>,
                old_pattern: String,
                new_pattern: Option<String>,
                reason: String,
                candidates: Vec<serde_json::Value>,
            }

            let (mut ok, mut fixed, mut check, mut lost) = (0usize, 0usize, 0usize, 0usize);
            let mut rows = Vec::with_capacity(cfg.sig.len());
            let mut resolved: Vec<(u32, String)> = Vec::new();
            let name_w = cfg.sig.iter().map(|s| s.name.len()).max().unwrap_or(10).clamp(6, 36);

            for entry in &mut cfg.sig {
                let pat = Pattern::parse(&entry.pattern)
                    .map_err(|e| format!("entry '{}': {e}", entry.name))?;
                let declared = entry.rva.as_deref().and_then(|s| parse_hex_or_dec(s).ok());
                let entry_old_secs = match entry.section.as_deref() {
                    Some(name) => old_img.target_sections(Some(name))?,
                    None => old_secs.clone(),
                };

                let out = migrate_entry(
                    &old_img,
                    &entry_old_secs,
                    &new_idx,
                    &pat,
                    declared,
                    out_fmt,
                    min_score,
                    &make_opts,
                );

                let delta_str = match (out.old_rva, out.new_rva) {
                    (Some(o), Some(n)) => Some(fmt_signed_hex(n as i64 - o as i64)),
                    _ => None,
                };
                let old_pat_str = entry.pattern.clone();

                let status_label = match out.status {
                    MigrationStatus::Ok => {
                        ok += 1;
                        if let Some(nr) = out.new_rva {
                            entry.rva = Some(format!("0x{nr:X}"));
                            resolved.push((nr, entry.name.clone()));
                        }
                        if !json {
                            println!(
                                "{}  {:<name_w$}  0x{:08X} -> 0x{:08X}  {}",
                                pal.ok("OK   "),
                                entry.name,
                                out.old_rva.unwrap_or(0),
                                out.new_rva.unwrap_or(0),
                                pal.dim(delta_str.as_deref().unwrap_or(""))
                            );
                        }
                        "ok"
                    }
                    MigrationStatus::Fixed => {
                        fixed += 1;
                        if let Some(nr) = out.new_rva {
                            entry.rva = Some(format!("0x{nr:X}"));
                            resolved.push((nr, entry.name.clone()));
                        }
                        if let Some(np) = &out.new_pattern {
                            entry.pattern = np.clone();
                        }
                        if !json {
                            println!(
                                "{}  {:<name_w$}  0x{:08X} -> 0x{:08X}  {}  ({:.0}%)  {}",
                                pal.bold(&pal.ok("FIXED")),
                                entry.name,
                                out.old_rva.unwrap_or(0),
                                out.new_rva.unwrap_or(0),
                                pal.dim(delta_str.as_deref().unwrap_or("")),
                                out.confidence * 100.0,
                                pal.dim(&out.reason)
                            );
                            if let Some(np) = &out.new_pattern {
                                println!("       {}", pal.dim(&format!("new: {np}")));
                            }
                        }
                        "fixed"
                    }
                    MigrationStatus::Check => {
                        check += 1;
                        if !json {
                            println!(
                                "{}  {:<name_w$}  top=0x{:08X} ({:.0}%)  {}",
                                pal.warn("CHECK"),
                                entry.name,
                                out.new_rva.unwrap_or(0),
                                out.confidence * 100.0,
                                pal.dim(&out.reason)
                            );
                            for c in out.candidates.iter().take(3) {
                                println!(
                                    "       {}",
                                    pal.dim(&format!(
                                        "cand {} rva=0x{:08X} score={:.0}% str={}",
                                        c.section,
                                        c.rva,
                                        c.score * 100.0,
                                        c.str_hits
                                    ))
                                );
                            }
                            if let Some(np) = &out.new_pattern {
                                println!("       {}", pal.dim(&format!("try: {np}")));
                            }
                        }
                        "check"
                    }
                    MigrationStatus::Lost => {
                        lost += 1;
                        if !json {
                            println!(
                                "{}  {:<name_w$}  {}",
                                pal.err("LOST "),
                                entry.name,
                                out.reason
                            );
                        }
                        "lost"
                    }
                };

                rows.push(MigRow {
                    name: entry.name.clone(),
                    status: status_label.to_string(),
                    confidence: (out.confidence * 1000.0).round() / 1000.0,
                    old_rva: out.old_rva.map(|v| format!("0x{v:X}")),
                    new_rva: out.new_rva.map(|v| format!("0x{v:X}")),
                    delta: delta_str,
                    old_pattern: old_pat_str,
                    new_pattern: out.new_pattern,
                    reason: out.reason,
                    candidates: out
                        .candidates
                        .into_iter()
                        .map(|c| {
                            serde_json::json!({
                                "section": c.section,
                                "rva": format!("0x{:X}", c.rva),
                                "score": (c.score * 1000.0).round() / 1000.0,
                                "str_hits": c.str_hits,
                            })
                        })
                        .collect(),
                });
            }

            if let Some(out_path) = &write {
                cfg.format = Some(out_fmt.as_str().to_string());
                cfg.save(out_path)?;
                if !json {
                    println!("{}", pal.dim(&format!("wrote {}", out_path.display())));
                }
            }
            if let Some(p) = &ida {
                write_ida_script(p, &resolved)?;
                if !json {
                    println!("{}", pal.dim(&format!("wrote {}", p.display())));
                }
            }
            if let Some(p) = &x64dbg {
                write_x64dbg_labels(p, &module_name_from_path(&new_pe), &resolved)?;
                if !json {
                    println!("{}", pal.dim(&format!("wrote {}", p.display())));
                }
            }

            if json {
                let obj = serde_json::json!({
                    "summary": { "ok": ok, "fixed": fixed, "check": check, "lost": lost, "total": cfg.sig.len() },
                    "results": rows,
                });
                println!("{}", serde_json::to_string_pretty(&obj).unwrap());
            } else {
                println!(
                    "{}",
                    pal.dim(&format!(
                        "summary: {ok} ok, {fixed} fixed, {check} check, {lost} lost (total {})",
                        cfg.sig.len()
                    ))
                );
            }

            Ok(if check == 0 && lost == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }

        Command::Init {
            out,
            from_exports,
            limit,
            fmt,
        } => {
            let mut entries = Vec::new();
            if let Some(pe_path) = from_exports {
                let img = PeImage::load(&pe_path)?;
                let secs = img.target_sections(None)?;
                let opts = MakeOptions::default();
                for sym in img.exports.iter().take(limit) {
                    if let Ok(res) = generate_signature(&img, sym.rva, &secs, &opts) {
                        if res.unique {
                            entries.push(SigEntry {
                                name: sym.name.clone(),
                                pattern: res.pattern.format(fmt),
                                rva: Some(format!("0x{:X}", sym.rva)),
                                section: Some(res.section),
                                note: None,
                            });
                        }
                    }
                }
            } else {
                entries.push(SigEntry {
                    name: "example_func".to_string(),
                    pattern: "48 89 5C 24 ? 57 48 83 EC 20".to_string(),
                    rva: Some("0x1000".to_string()),
                    section: Some(".text".to_string()),
                    note: None,
                });
            }

            let file = SigFile {
                format: Some(fmt.as_str().to_string()),
                sig: entries,
            };
            let count = file.sig.len();
            file.save(&out)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "out": out.display().to_string(), "count": count })
                );
            } else {
                println!("wrote {count} signature(s) to {}", out.display());
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
