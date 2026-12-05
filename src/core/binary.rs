use crate::core::crypto::{compute_hashes, DigestSet};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct MitigationFlag {
    pub name: &'static str,
    pub enabled: bool,
    pub detail: &'static str,
}

#[derive(Clone, Debug)]
pub struct BinarySection {
    pub name: String,
    pub virtual_addr: u64,
    pub virtual_size: u64,
    pub raw_offset: u64,
    pub raw_size: u64,
    pub permissions: String,
    pub is_rwx: bool,
    pub entropy: f64,
}

#[derive(Clone, Debug)]
pub struct ExtractedString {
    pub offset: usize,
    pub encoding: &'static str,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct BinaryAnalysis {
    pub file_name: String,
    pub file_size: u64,
    pub format: String,
    pub machine: String,
    pub entry_point: u64,
    pub image_base: u64,
    pub subsystem: String,
    pub overall_entropy: f64,
    pub digests: DigestSet,
    pub mitigations: Vec<MitigationFlag>,
    pub sections: Vec<BinarySection>,
    pub alerts: Vec<String>,
    pub raw_bytes: Vec<u8>,
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    (ent * 1000.0).round() / 1000.0
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    data.get(off..off + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

pub fn analyze_binary_bytes(file_name: String, raw_bytes: Vec<u8>) -> Result<BinaryAnalysis, String> {
    let file_size = raw_bytes.len() as u64;
    let overall_entropy = shannon_entropy(&raw_bytes);
    let digests = compute_hashes(&raw_bytes);

    if raw_bytes.len() >= 64 && &raw_bytes[0..2] == b"MZ" {
        if let Some(pe_off_u32) = read_u32_le(&raw_bytes, 0x3C) {
            let pe_off = pe_off_u32 as usize;
            if raw_bytes.get(pe_off..pe_off + 4) == Some(b"PE\0\0") {
                return parse_pe(file_name, raw_bytes, file_size, overall_entropy, digests, pe_off);
            }
        }
    }

    if raw_bytes.len() >= 64 && &raw_bytes[0..4] == b"\x7fELF" {
        return parse_elf(file_name, raw_bytes, file_size, overall_entropy, digests);
    }

    let mut alerts = Vec::new();
    if overall_entropy >= 7.2 {
        alerts.push(format!("High overall entropy ({:.2}) — có thể bị nén/mã hóa.", overall_entropy));
    }

    Ok(BinaryAnalysis {
        file_name,
        file_size,
        format: "Raw / Unrecognized Binary".into(),
        machine: "Unknown".into(),
        entry_point: 0,
        image_base: 0,
        subsystem: "N/A".into(),
        overall_entropy,
        digests,
        mitigations: vec![],
        sections: vec![],
        alerts,
        raw_bytes,
    })
}

pub fn analyze_binary_file(path: &Path) -> Result<BinaryAnalysis, String> {
    let bytes = fs::read(path).map_err(|e| format!("Không đọc được file: {}", e))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "binary".into());
    analyze_binary_bytes(name, bytes)
}

fn parse_pe(
    file_name: String,
    raw: Vec<u8>,
    file_size: u64,
    overall_entropy: f64,
    digests: DigestSet,
    pe_off: usize,
) -> Result<BinaryAnalysis, String> {
    let coff = pe_off + 4;
    let machine_id = read_u16_le(&raw, coff).ok_or("COFF header bị cắt cụt")?;
    let num_sections = read_u16_le(&raw, coff + 2).unwrap_or(0) as usize;
    let opt_size = read_u16_le(&raw, coff + 16).unwrap_or(0) as usize;
    let opt = coff + 20;
    let magic = read_u16_le(&raw, opt).unwrap_or(0);
    let is_pe64 = magic == 0x20B;

    let machine = match machine_id {
        0x8664 => "x86_64 (AMD64)",
        0x014C => "x86 (i386)",
        0xAA64 => "ARM64",
        _ => "Other PE Arch",
    }
    .to_string();

    let entry_point = read_u32_le(&raw, opt + 16).unwrap_or(0) as u64;
    let image_base = if is_pe64 {
        read_u64_le(&raw, opt + 24).unwrap_or(0)
    } else {
        read_u32_le(&raw, opt + 28).unwrap_or(0) as u64
    };

    let subsys_off = if is_pe64 { opt + 68 } else { opt + 68 };
    let dll_char_off = opt + 70;
    let subsys_val = read_u16_le(&raw, subsys_off).unwrap_or(0);
    let dll_chars = read_u16_le(&raw, dll_char_off).unwrap_or(0);

    let subsystem = match subsys_val {
        1 => "Native / Driver",
        2 => "Windows GUI",
        3 => "Windows Console (CUI)",
        10 => "EFI Application",
        _ => "Other Subsystem",
    }
    .to_string();

    let mitigations = vec![
        MitigationFlag {
            name: "ASLR (DYNAMIC_BASE)",
            enabled: (dll_chars & 0x0040) != 0,
            detail: "Ngẫu nhiên hóa địa chỉ nền ảnh khi nạp (0x0040)",
        },
        MitigationFlag {
            name: "High-Entropy 64-bit ASLR",
            enabled: (dll_chars & 0x0020) != 0,
            detail: "Không gian địa chỉ ASLR 64-bit mở rộng (0x0020)",
        },
        MitigationFlag {
            name: "DEP / NX (NX_COMPAT)",
            enabled: (dll_chars & 0x0100) != 0,
            detail: "Ngăn thực thi mã trên vùng nhớ dữ liệu (0x0100)",
        },
        MitigationFlag {
            name: "Control Flow Guard (CFG)",
            enabled: (dll_chars & 0x4000) != 0,
            detail: "Bảo vệ gián tiếp lời gọi hàm chống ROP/JOP (0x4000)",
        },
        MitigationFlag {
            name: "No SEH (NO_SEH)",
            enabled: (dll_chars & 0x0400) != 0,
            detail: "Không dùng Structured Exception Handler bảng tĩnh (0x0400)",
        },
        MitigationFlag {
            name: "Force Integrity",
            enabled: (dll_chars & 0x0080) != 0,
            detail: "Yêu cầu kiểm tra chữ ký số khi nạp (0x0080)",
        },
    ];

    let sec_table = opt + opt_size;
    let mut sections = Vec::new();
    let mut alerts = Vec::new();

    for i in 0..num_sections.min(96) {
        let off = sec_table + i * 40;
        if off + 40 > raw.len() {
            break;
        }
        let name_bytes = &raw[off..off + 8];
        let name = String::from_utf8_lossy(name_bytes)
            .trim_end_matches('\0')
            .to_string();
        let virtual_size = read_u32_le(&raw, off + 8).unwrap_or(0) as u64;
        let virtual_addr = read_u32_le(&raw, off + 12).unwrap_or(0) as u64;
        let raw_size = read_u32_le(&raw, off + 16).unwrap_or(0) as u64;
        let raw_offset = read_u32_le(&raw, off + 20).unwrap_or(0) as u64;
        let chars = read_u32_le(&raw, off + 36).unwrap_or(0);

        let r = (chars & 0x4000_0000) != 0;
        let w = (chars & 0x8000_0000) != 0;
        let x = (chars & 0x2000_0000) != 0;
        let permissions = format!(
            "{}{}{}",
            if r { 'R' } else { '-' },
            if w { 'W' } else { '-' },
            if x { 'X' } else { '-' }
        );
        let is_rwx = w && x;

        let start = raw_offset as usize;
        let end = start.saturating_add(raw_size as usize).min(raw.len());
        let entropy = if start < end {
            shannon_entropy(&raw[start..end])
        } else {
            0.0
        };

        if is_rwx {
            alerts.push(format!("Section '{}' có quyền W+X (Writable + Executable)!", name));
        }
        if entropy >= 7.2 {
            alerts.push(format!(
                "Section '{}' có entropy cao ({:.2}) — nghi vấn packed/encrypted.",
                name, entropy
            ));
        }

        sections.push(BinarySection {
            name,
            virtual_addr,
            virtual_size,
            raw_offset,
            raw_size,
            permissions,
            is_rwx,
            entropy,
        });
    }

    if (dll_chars & 0x0040) == 0 {
        alerts.push("Binary KHÔNG bật ASLR (DYNAMIC_BASE).".into());
    }
    if (dll_chars & 0x0100) == 0 {
        alerts.push("Binary KHÔNG bật DEP/NX (NX_COMPAT).".into());
    }

    Ok(BinaryAnalysis {
        file_name,
        file_size,
        format: if is_pe64 { "PE32+ (64-bit)" } else { "PE32 (32-bit)" }.into(),
        machine,
        entry_point,
        image_base,
        subsystem,
        overall_entropy,
        digests,
        mitigations,
        sections,
        alerts,
        raw_bytes: raw,
    })
}

fn parse_elf(
    file_name: String,
    raw: Vec<u8>,
    file_size: u64,
    overall_entropy: f64,
    digests: DigestSet,
) -> Result<BinaryAnalysis, String> {
    let class = raw.get(4).copied().unwrap_or(0);
    let is_64 = class == 2;
    let e_type = read_u16_le(&raw, 16).unwrap_or(0);
    let e_machine = read_u16_le(&raw, 18).unwrap_or(0);
    let entry_point = if is_64 {
        read_u64_le(&raw, 24).unwrap_or(0)
    } else {
        read_u32_le(&raw, 24).unwrap_or(0) as u64
    };

    let machine = match e_machine {
        0x3E => "x86_64 (AMD64)",
        0x03 => "x86 (i386)",
        0xB7 => "AArch64",
        _ => "Other ELF Arch",
    }
    .to_string();

    let is_pie = e_type == 3; // ET_DYN
    let mut has_nx_stack = true;
    let mut sections = Vec::new();
    let mut alerts = Vec::new();

    if is_64 && raw.len() >= 64 {
        let phoff = read_u64_le(&raw, 32).unwrap_or(0) as usize;
        let phentsize = read_u16_le(&raw, 54).unwrap_or(0) as usize;
        let phnum = read_u16_le(&raw, 56).unwrap_or(0) as usize;

        for i in 0..phnum.min(64) {
            let off = phoff.saturating_add(i * phentsize);
            if off + 8 > raw.len() {
                break;
            }
            let p_type = read_u32_le(&raw, off).unwrap_or(0);
            let p_flags = read_u32_le(&raw, off + 4).unwrap_or(0);
            if p_type == 0x6474_E551 {
                // PT_GNU_STACK: PF_X = 1
                has_nx_stack = (p_flags & 1) == 0;
            }
        }

        let shoff = read_u64_le(&raw, 40).unwrap_or(0) as usize;
        let shentsize = read_u16_le(&raw, 58).unwrap_or(0) as usize;
        let shnum = read_u16_le(&raw, 60).unwrap_or(0) as usize;
        let shstrndx = read_u16_le(&raw, 62).unwrap_or(0) as usize;

        let strtab_slice: &[u8] = if shstrndx < shnum && shentsize >= 64 {
            let soff = shoff.saturating_add(shstrndx * shentsize);
            if soff + 40 <= raw.len() {
                let s_off = read_u64_le(&raw, soff + 24).unwrap_or(0) as usize;
                let s_size = read_u64_le(&raw, soff + 32).unwrap_or(0) as usize;
                raw.get(s_off..s_off.saturating_add(s_size).min(raw.len())).unwrap_or(&[])
            } else {
                &[]
            }
        } else {
            &[]
        };

        for i in 0..shnum.min(96) {
            let off = shoff.saturating_add(i * shentsize);
            if off + 40 > raw.len() {
                break;
            }
            let name_idx = read_u32_le(&raw, off).unwrap_or(0) as usize;
            let name = strtab_slice
                .get(name_idx..)
                .and_then(|s| s.split(|&b| b == 0).next())
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_else(|| format!("sec_{}", i));
            let flags = read_u64_le(&raw, off + 8).unwrap_or(0);
            let addr = read_u64_le(&raw, off + 16).unwrap_or(0);
            let s_off = read_u64_le(&raw, off + 24).unwrap_or(0);
            let s_size = read_u64_le(&raw, off + 32).unwrap_or(0);

            let w = (flags & 1) != 0;
            let a = (flags & 2) != 0;
            let x = (flags & 4) != 0;
            let is_rwx = w && x;
            let start = s_off as usize;
            let end = start.saturating_add(s_size as usize).min(raw.len());
            let entropy = if start < end && !name.is_empty() {
                shannon_entropy(&raw[start..end])
            } else {
                0.0
            };

            if is_rwx {
                alerts.push(format!("ELF section '{}' có quyền W+X!", name));
            }
            sections.push(BinarySection {
                name,
                virtual_addr: addr,
                virtual_size: s_size,
                raw_offset: s_off,
                raw_size: s_size,
                permissions: format!(
                    "{}{}{}",
                    if a { 'R' } else { '-' },
                    if w { 'W' } else { '-' },
                    if x { 'X' } else { '-' }
                ),
                is_rwx,
                entropy,
            });
        }
    }

    let mitigations = vec![
        MitigationFlag {
            name: "PIE (ET_DYN)",
            enabled: is_pie,
            detail: "Position Independent Executable hỗ trợ ASLR",
        },
        MitigationFlag {
            name: "NX Stack (PT_GNU_STACK)",
            enabled: has_nx_stack,
            detail: "Stack không cho phép thực thi mã",
        },
    ];

    Ok(BinaryAnalysis {
        file_name,
        file_size,
        format: if is_64 { "ELF64" } else { "ELF32" }.into(),
        machine,
        entry_point,
        image_base: 0,
        subsystem: if is_pie { "Shared/PIE ELF" } else { "Static Exec ELF" }.into(),
        overall_entropy,
        digests,
        mitigations,
        sections,
        alerts,
        raw_bytes: raw,
    })
}

pub fn extract_strings(data: &[u8], min_len: usize, limit: usize) -> Vec<ExtractedString> {
    let min_l = min_len.max(3);
    let mut out = Vec::new();
    let is_printable = |b: u8| (0x20..=0x7E).contains(&b) || b == b'\t';

    // ASCII pass
    let mut i = 0usize;
    while i < data.len() && out.len() < limit {
        if is_printable(data[i]) {
            let start = i;
            while i < data.len() && is_printable(data[i]) && (i - start) < 512 {
                i += 1;
            }
            if i - start >= min_l {
                out.push(ExtractedString {
                    offset: start,
                    encoding: "ASCII",
                    text: String::from_utf8_lossy(&data[start..i]).into_owned(),
                });
            }
        }
        i += 1;
    }

    // UTF-16LE pass (common in Windows PE binaries)
    let mut j = 0usize;
    while j + 1 < data.len() && out.len() < limit {
        let prev_is_ascii = j > 0 && is_printable(data[j - 1]);
        if !prev_is_ascii && is_printable(data[j]) && data[j + 1] == 0 {
            let start = j;
            let mut chars = String::new();
            while j + 1 < data.len() && is_printable(data[j]) && data[j + 1] == 0 && chars.len() < 256 {
                chars.push(data[j] as char);
                j += 2;
            }
            if chars.len() >= min_l {
                out.push(ExtractedString {
                    offset: start,
                    encoding: "UTF-16LE",
                    text: chars,
                });
            }
        } else {
            j += 1;
        }
    }

    out.sort_by_key(|s| s.offset);
    out.truncate(limit);
    out
}

pub fn format_hexdump(data: &[u8], offset: usize, rows: usize) -> String {
    let start = offset.min(data.len());
    let max_bytes = (rows * 16).min(data.len().saturating_sub(start));
    let slice = &data[start..start + max_bytes];
    let mut out = String::new();

    for (row_idx, chunk) in slice.chunks(16).enumerate() {
        let addr = start + row_idx * 16;
        out.push_str(&format!("{:08X}  ", addr));
        for col in 0..16 {
            if col == 8 {
                out.push(' ');
            }
            if let Some(&b) = chunk.get(col) {
                out.push_str(&format!("{:02X} ", b));
            } else {
                out.push_str("   ");
            }
        }
        out.push_str(" |");
        for &b in chunk {
            let ch = if (0x20..=0x7E).contains(&b) { b as char } else { '.' };
            out.push(ch);
        }
        out.push_str("|\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_and_strings_and_current_exe_pe_parse() {
        assert_eq!(shannon_entropy(&[0u8; 64]), 0.0);
        let uniform: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy(&uniform) - 8.0).abs() < 0.001);

        let sample = b"\x00\x00HelloWorld123\x00L\x00V\x00X\x00O\x00S\x00\x00";
        let strs = extract_strings(sample, 4, 20);
        assert!(strs.iter().any(|s| s.text == "HelloWorld123" && s.encoding == "ASCII"));
        assert!(strs.iter().any(|s| s.text == "LVXOS" && s.encoding == "UTF-16LE"));

        // Inspect current test runner exe on Windows to verify real PE32+ parser
        if let Ok(exe) = std::env::current_exe() {
            let parsed = analyze_binary_file(&exe).unwrap();
            assert!(parsed.format.contains("PE32"));
            assert!(!parsed.sections.is_empty());
            assert!(parsed.sections.iter().any(|s| s.name == ".text"));
        }
    }
}
