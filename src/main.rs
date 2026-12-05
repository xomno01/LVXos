#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod apps;
mod core;
mod theme;
mod types;

use apps::LvxOsApp;

fn run_self_check() -> Result<(), String> {
    println!("LVX//OS v3.0.0 Native Rust White-Hat SecOps — Self-Check");

    // 1. Verify Real OS Telemetry
    let mut mon = core::sysmon::SysMonitor::new();
    let snap = mon.sample(1.0);
    mon.refresh_sockets();
    println!(
        "[OK] SysMon   : CPU={:.1}% ({} cores) | RAM={:.2}/{:.2} GB | Procs={} | Sockets={}",
        snap.cpu_global,
        snap.cpu_cores.len(),
        snap.mem_used_gb,
        snap.mem_total_gb,
        snap.proc_count,
        mon.sockets.len()
    );

    // 2. Verify Self PE32+ Binary Analysis
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let bin = core::binary::analyze_binary_file(&exe)?;
    let aslr = bin.mitigations.iter().any(|m| m.name.contains("ASLR") && m.enabled);
    let dep = bin.mitigations.iter().any(|m| m.name.contains("DEP") && m.enabled);
    println!(
        "[OK] BinSight : {} | {} | {} sections | Entropy={:.3} | ASLR={} | DEP={}",
        bin.format,
        bin.machine,
        bin.sections.len(),
        bin.overall_entropy,
        aslr,
        dep
    );

    // 3. Verify CVSS v3.1 & Crypto Core
    let cvss = core::security::calculate_cvss31(&core::security::Cvss31Metrics::default())?;
    let ct = core::crypto::aes_gcm_encrypt("self-check", "Pass#2026")?;
    let pt = core::crypto::aes_gcm_decrypt(&ct, "Pass#2026")?;
    if cvss.score != 9.8 || pt != "self-check" {
        return Err("Crypto/CVSS self-check mismatch".into());
    }
    println!("[OK] Crypto   : CVSS={} ({}) | AES-256-GCM roundtrip verified", cvss.score, cvss.severity);

    Ok(())
}

fn main() -> eframe::Result<()> {
    if std::env::args().any(|a| a == "--self-check") {
        if let Err(e) = run_self_check() {
            eprintln!("[FAIL] {}", e);
            std::process::exit(1);
        }
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1360.0, 840.0])
            .with_min_inner_size([960.0, 620.0])
            .with_title("LVX//OS v3.0 — Native Rust White-Hat SecOps Workstation"),
        ..Default::default()
    };

    eframe::run_native(
        "LVX//OS v3.0",
        options,
        Box::new(|cc| Ok(Box::new(LvxOsApp::new(cc)))),
    )
}
