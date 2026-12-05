use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
pub enum AppId {
    Terminal,
    SysGuard,
    PortHawk,
    NetAudit,
    BinSight,
    SecretHunter,
    CipherVault,
    FileOps,
    ReportForge,
}

impl AppId {
    pub fn all() -> &'static [AppId] {
        &[
            AppId::Terminal,
            AppId::SysGuard,
            AppId::PortHawk,
            AppId::NetAudit,
            AppId::BinSight,
            AppId::SecretHunter,
            AppId::CipherVault,
            AppId::FileOps,
            AppId::ReportForge,
        ]
    }

    pub fn title(self) -> &'static str {
        match self {
            AppId::Terminal => "LVX-Term — Native Shell",
            AppId::SysGuard => "SysGuard — Process & Sockets",
            AppId::PortHawk => "PortHawk — Async Scanner",
            AppId::NetAudit => "NetAudit — Web, TLS & DNS",
            AppId::BinSight => "BinSight — PE/ELF Analyzer",
            AppId::SecretHunter => "SecretHunter — Code Audit",
            AppId::CipherVault => "CipherVault — Crypto Lab",
            AppId::FileOps => "FileOps — Native Explorer",
            AppId::ReportForge => "ReportForge — CVSS & Reports",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            AppId::Terminal => "LVX-Term",
            AppId::SysGuard => "SysGuard",
            AppId::PortHawk => "PortHawk",
            AppId::NetAudit => "NetAudit",
            AppId::BinSight => "BinSight",
            AppId::SecretHunter => "SecretHunter",
            AppId::CipherVault => "CipherVault",
            AppId::FileOps => "FileOps",
            AppId::ReportForge => "ReportForge",
        }
    }

    pub fn subtitle(self) -> &'static str {
        match self {
            AppId::Terminal => "PowerShell + built-in SecOps commands",
            AppId::SysGuard => "Real CPU/RAM telemetry, processes & netstat",
            AppId::PortHawk => "High-concurrency TCP scanner & banner grabber",
            AppId::NetAudit => "Security headers, X.509 TLS, DoH DNS & CORS",
            AppId::BinSight => "PE/ELF mitigations, section entropy, strings & hex",
            AppId::SecretHunter => "Recursive leak scanner with masked previews",
            AppId::CipherVault => "AES-GCM, ChaCha20, Ed25519, JWT, CIDR & Hash",
            AppId::FileOps => "Fast Windows filesystem navigator & preview",
            AppId::ReportForge => "FIRST CVSS v3.1 calculator & MD/JSON export",
        }
    }

    pub fn default_workspace(self) -> WorkspaceId {
        match self {
            AppId::Terminal | AppId::PortHawk | AppId::NetAudit => WorkspaceId::Ws1Recon,
            AppId::BinSight | AppId::SecretHunter | AppId::FileOps => WorkspaceId::Ws2Binary,
            AppId::CipherVault | AppId::ReportForge => WorkspaceId::Ws3Crypto,
            AppId::SysGuard => WorkspaceId::Ws4Ops,
        }
    }

    pub fn default_size(self) -> [f32; 2] {
        match self {
            AppId::Terminal => [780.0, 500.0],
            AppId::SysGuard => [860.0, 560.0],
            AppId::PortHawk => [760.0, 520.0],
            AppId::NetAudit => [860.0, 580.0],
            AppId::BinSight => [880.0, 600.0],
            AppId::SecretHunter => [800.0, 520.0],
            AppId::CipherVault => [820.0, 560.0],
            AppId::FileOps => [780.0, 520.0],
            AppId::ReportForge => [900.0, 580.0],
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
pub enum WorkspaceId {
    Ws1Recon,
    Ws2Binary,
    Ws3Crypto,
    Ws4Ops,
}

impl WorkspaceId {
    pub fn all() -> &'static [WorkspaceId] {
        &[
            WorkspaceId::Ws1Recon,
            WorkspaceId::Ws2Binary,
            WorkspaceId::Ws3Crypto,
            WorkspaceId::Ws4Ops,
        ]
    }

    pub fn label(self) -> &'static str {
        match self {
            WorkspaceId::Ws1Recon => "1:RECON",
            WorkspaceId::Ws2Binary => "2:BINARY",
            WorkspaceId::Ws3Crypto => "3:CRYPTO",
            WorkspaceId::Ws4Ops => "4:OPS",
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum ThemeKind {
    Obsidian,
    Amber,
    Crimson,
    Arctic,
}

impl ThemeKind {
    pub fn next(self) -> Self {
        match self {
            ThemeKind::Obsidian => ThemeKind::Amber,
            ThemeKind::Amber => ThemeKind::Crimson,
            ThemeKind::Crimson => ThemeKind::Arctic,
            ThemeKind::Arctic => ThemeKind::Obsidian,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ThemeKind::Obsidian => "Obsidian Teal",
            ThemeKind::Amber => "Amber CRT",
            ThemeKind::Crimson => "Carbon Crimson",
            ThemeKind::Arctic => "Arctic Light",
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum ToastKind {
    Info,
    Ok,
    Warn,
    Err,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub id: u64,
    pub title: String,
    pub target: String,
    pub cwe: String,
    pub cvss_score: f64,
    pub severity: String,
    pub vector: String,
    pub evidence: String,
    pub remediation: String,
    pub created_at: String,
}

#[derive(Clone, Debug)]
pub enum OsAction {
    OpenApp(AppId),
    InspectBinary(PathBuf),
    ScanFolderSecrets(PathBuf),
    AuditUrl(String),
    ScanPorts(String),
    AddFinding(Finding),
    Toast(String, ToastKind),
    SwitchTheme(ThemeKind),
}
