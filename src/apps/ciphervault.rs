use crate::core::crypto::{
    aes_gcm_decrypt, aes_gcm_encrypt, b64_decode, b64_encode, b64url_decode, b64url_encode,
    chacha20_decrypt, chacha20_encrypt, compute_file_hashes, compute_hashes, ed25519_generate,
    ed25519_sign, ed25519_verify, hex_decode, hex_encode, hmac_sha256_hex, url_decode, url_encode,
    verify_jwt_hs256, DigestSet,
};
use crate::core::security::{
    analyze_jwt, analyze_password, calculate_cidr, generate_secure_password,
};
use crate::theme::{badge, card_frame, severity_color, ThemePalette};
use crate::types::{OsAction, ToastKind};
use egui::{RichText, ScrollArea};

#[derive(Copy, Clone, PartialEq, Eq)]
enum VaultTab {
    HashFile,
    AeadVault,
    Ed25519Sig,
    JwtLab,
    CodecCidr,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum AeadAlgo {
    Aes256Gcm,
    ChaCha20Poly1305,
}

pub struct CipherVaultApp {
    tab: VaultTab,

    // Hash & File
    hash_input: String,
    hmac_key: String,
    file_path: String,
    file_size: u64,
    file_digests: Option<DigestSet>,
    expected_sha256: String,
    file_err: Option<String>,

    // AEAD Vault
    aead_algo: AeadAlgo,
    aead_pass: String,
    aead_plain: String,
    aead_cipher: String,
    aead_status: String,

    // Ed25519
    ed_priv: String,
    ed_pub: String,
    ed_msg: String,
    ed_sig: String,
    ed_status: String,

    // JWT
    jwt_input: String,
    jwt_secret: String,
    jwt_verify_status: String,

    // Codec, CIDR & PassGen
    codec_in: String,
    codec_out: String,
    cidr_in: String,
    pwd_len: usize,
    pwd_val: String,
}

impl CipherVaultApp {
    pub fn new() -> Self {
        let (sk, pk) = ed25519_generate();
        let pwd = generate_secure_password(22, true, true, true, true);
        Self {
            tab: VaultTab::HashFile,
            hash_input: "LVX//OS v3.0 Native Rust Integrity Check".into(),
            hmac_key: String::new(),
            file_path: String::new(),
            file_size: 0,
            file_digests: None,
            expected_sha256: String::new(),
            file_err: None,
            aead_algo: AeadAlgo::Aes256Gcm,
            aead_pass: String::new(),
            aead_plain: "Confidential White-Hat Assessment Payload".into(),
            aead_cipher: String::new(),
            aead_status: String::new(),
            ed_priv: sk,
            ed_pub: pk,
            ed_msg: "LVX//OS Signed Audit Artifact".into(),
            ed_sig: String::new(),
            ed_status: String::new(),
            jwt_input: String::new(),
            jwt_secret: String::new(),
            jwt_verify_status: String::new(),
            codec_in: "LVX//OS SecOps Workstation".into(),
            codec_out: String::new(),
            cidr_in: "10.20.30.40/22".into(),
            pwd_len: 22,
            pwd_val: pwd,
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, p: &ThemePalette, actions: &mut Vec<OsAction>) {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.tab, VaultTab::HashFile, "Hash & File Checksum");
            ui.selectable_value(&mut self.tab, VaultTab::AeadVault, "AES-GCM / ChaCha20");
            ui.selectable_value(&mut self.tab, VaultTab::Ed25519Sig, "Ed25519 Sign");
            ui.selectable_value(&mut self.tab, VaultTab::JwtLab, "JWT Linter");
            ui.selectable_value(&mut self.tab, VaultTab::CodecCidr, "Codec, CIDR & PassGen");
        });
        ui.separator();

        ScrollArea::vertical().id_salt("ciphervault_scroll").show(ui, |ui| match self.tab {
            VaultTab::HashFile => self.ui_hash(ui, p, actions),
            VaultTab::AeadVault => self.ui_aead(ui, p),
            VaultTab::Ed25519Sig => self.ui_ed25519(ui, p),
            VaultTab::JwtLab => self.ui_jwt(ui, p),
            VaultTab::CodecCidr => self.ui_codec_cidr(ui, p, actions),
        });
    }

    fn ui_hash(&mut self, ui: &mut egui::Ui, p: &ThemePalette, actions: &mut Vec<OsAction>) {
        card_frame(p).show(ui, |ui| {
            ui.label(RichText::new("Live Text Digest & HMAC-SHA256").strong());
            ui.add_sized([ui.available_width(), 54.0], egui::TextEdit::multiline(&mut self.hash_input));
            ui.horizontal(|ui| {
                ui.label("HMAC Key:");
                ui.text_edit_singleline(&mut self.hmac_key);
            });
            let d = compute_hashes(self.hash_input.as_bytes());
            let hmac_val = if self.hmac_key.is_empty() {
                "(nhập HMAC key để tính)".into()
            } else {
                hmac_sha256_hex(self.hmac_key.as_bytes(), self.hash_input.as_bytes())
            };
            for (lbl, val) in [
                ("MD5", &d.md5),
                ("SHA-1", &d.sha1),
                ("SHA-256", &d.sha256),
                ("SHA-512", &d.sha512),
                ("HMAC-256", &hmac_val),
            ] {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{:<8}", lbl)).monospace().color(p.accent));
                    ui.label(RichText::new(val).monospace().size(11.5));
                    if ui.small_button("Copy").clicked() {
                        ui.ctx().copy_text(val.clone());
                        actions.push(OsAction::Toast(format!("Copied {}", lbl), ToastKind::Ok));
                    }
                });
            }
        });

        ui.add_space(6.0);
        card_frame(p).show(ui, |ui| {
            ui.label(RichText::new("Streaming Local File Integrity Checksum").strong());
            ui.horizontal(|ui| {
                if ui.button("Pick File to Hash...").clicked() {
                    if let Some(path) = rfd::FileDialog::new().pick_file() {
                        self.file_path = path.display().to_string();
                        match compute_file_hashes(&path) {
                            Ok((sz, dig)) => {
                                self.file_size = sz;
                                self.file_digests = Some(dig);
                                self.file_err = None;
                            }
                            Err(e) => self.file_err = Some(e),
                        }
                    }
                }
                ui.label(RichText::new(&self.file_path).monospace().size(12.0));
            });
            ui.horizontal(|ui| {
                ui.label("Expected SHA-256:");
                ui.add_sized([340.0, 22.0], egui::TextEdit::singleline(&mut self.expected_sha256));
            });
            if let Some(err) = &self.file_err {
                ui.label(RichText::new(err).color(p.err));
            }
            if let Some(fd) = &self.file_digests {
                ui.label(RichText::new(format!("Size: {} bytes", self.file_size)).monospace());
                ui.label(RichText::new(format!("SHA-256: {}", fd.sha256)).monospace().size(11.5));
                ui.label(RichText::new(format!("SHA-512: {}", fd.sha512)).monospace().size(11.5));
                let exp = self.expected_sha256.trim().to_ascii_lowercase();
                if !exp.is_empty() {
                    if exp == fd.sha256 {
                        badge(ui, "CHECKSUM MATCH", p.ok);
                    } else {
                        badge(ui, "CHECKSUM MISMATCH", p.err);
                    }
                }
            }
        });
    }

    fn ui_aead(&mut self, ui: &mut egui::Ui, p: &ThemePalette) {
        card_frame(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Cipher:").strong());
                ui.selectable_value(&mut self.aead_algo, AeadAlgo::Aes256Gcm, "AES-256-GCM");
                ui.selectable_value(&mut self.aead_algo, AeadAlgo::ChaCha20Poly1305, "ChaCha20-Poly1305");
                ui.label("KDF: PBKDF2-HMAC-SHA256 (100k)");
            });
            ui.horizontal(|ui| {
                ui.label("Passphrase:");
                ui.add_sized([260.0, 24.0], egui::TextEdit::singleline(&mut self.aead_pass).password(true));
            });
            ui.label("Plaintext:");
            ui.add_sized([ui.available_width(), 64.0], egui::TextEdit::multiline(&mut self.aead_plain));
            ui.horizontal(|ui| {
                if ui.button("Encrypt ->").clicked() {
                    let res = match self.aead_algo {
                        AeadAlgo::Aes256Gcm => aes_gcm_encrypt(&self.aead_plain, &self.aead_pass),
                        AeadAlgo::ChaCha20Poly1305 => chacha20_encrypt(&self.aead_plain, &self.aead_pass),
                    };
                    match res {
                        Ok(ct) => {
                            self.aead_cipher = ct;
                            self.aead_status = "Mã hóa thành công với random Salt + Nonce.".into();
                        }
                        Err(e) => self.aead_status = format!("Lỗi: {}", e),
                    }
                }
                if ui.button("<- Decrypt").clicked() {
                    let res = match self.aead_algo {
                        AeadAlgo::Aes256Gcm => aes_gcm_decrypt(&self.aead_cipher, &self.aead_pass),
                        AeadAlgo::ChaCha20Poly1305 => chacha20_decrypt(&self.aead_cipher, &self.aead_pass),
                    };
                    match res {
                        Ok(pt) => {
                            self.aead_plain = pt;
                            self.aead_status = "Giải mã & xác thực AEAD Tag thành công.".into();
                        }
                        Err(e) => self.aead_status = format!("Lỗi: {}", e),
                    }
                }
            });
            ui.label("Encrypted JSON Bundle:");
            ui.add_sized([ui.available_width(), 100.0], egui::TextEdit::multiline(&mut self.aead_cipher).font(egui::TextStyle::Monospace));
            if !self.aead_status.is_empty() {
                ui.label(RichText::new(&self.aead_status).color(p.accent));
            }
        });
    }

    fn ui_ed25519(&mut self, ui: &mut egui::Ui, p: &ThemePalette) {
        card_frame(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Ed25519 Asymmetric Signature Lab").strong());
                if ui.button("Generate New Keypair").clicked() {
                    let (sk, pk) = ed25519_generate();
                    self.ed_priv = sk;
                    self.ed_pub = pk;
                    self.ed_sig.clear();
                    self.ed_status = "Đã tạo cặp khóa Ed25519 mới bằng OsRng.".into();
                }
            });
            ui.horizontal(|ui| {
                ui.label("Private (32B Hex):");
                ui.add_sized([ui.available_width(), 22.0], egui::TextEdit::singleline(&mut self.ed_priv).font(egui::TextStyle::Monospace));
            });
            ui.horizontal(|ui| {
                ui.label("Public  (32B Hex):");
                ui.add_sized([ui.available_width(), 22.0], egui::TextEdit::singleline(&mut self.ed_pub).font(egui::TextStyle::Monospace));
            });
            ui.label("Message:");
            ui.add_sized([ui.available_width(), 48.0], egui::TextEdit::multiline(&mut self.ed_msg));
            ui.horizontal(|ui| {
                if ui.button("Sign Message").clicked() {
                    match ed25519_sign(&self.ed_priv, self.ed_msg.as_bytes()) {
                        Ok(s) => {
                            self.ed_sig = s;
                            self.ed_status = "Đã ký thông điệp bằng Ed25519.".into();
                        }
                        Err(e) => self.ed_status = e,
                    }
                }
                if ui.button("Verify Signature").clicked() {
                    match ed25519_verify(&self.ed_pub, self.ed_msg.as_bytes(), &self.ed_sig) {
                        Ok(true) => self.ed_status = "VALID: Chữ ký Ed25519 khớp 100%.".into(),
                        Ok(false) => self.ed_status = "INVALID: Chữ ký KHÔNG hợp lệ hoặc thông điệp bị sửa.".into(),
                        Err(e) => self.ed_status = e,
                    }
                }
            });
            ui.label("Signature (64B Hex):");
            ui.add_sized([ui.available_width(), 44.0], egui::TextEdit::multiline(&mut self.ed_sig).font(egui::TextStyle::Monospace));
            if !self.ed_status.is_empty() {
                ui.label(RichText::new(&self.ed_status).color(p.accent));
            }
        });
    }

    fn ui_jwt(&mut self, ui: &mut egui::Ui, p: &ThemePalette) {
        card_frame(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("JWT Decoder & Security Linter (Offline)").strong());
                if ui.small_button("Load Weak Sample").clicked() {
                    let h = b64url_encode(r#"{"alg":"HS256","typ":"JWT"}"#);
                    let pay = b64url_encode(r#"{"sub":"auditor","api_key":"demo_hardcoded_secret","exp":1700000000}"#);
                    self.jwt_input = format!("{}.{}.demo_sig", h, pay);
                }
            });
            ui.add_sized([ui.available_width(), 60.0], egui::TextEdit::multiline(&mut self.jwt_input).font(egui::TextStyle::Monospace));
        });

        if self.jwt_input.trim().is_empty() {
            return;
        }
        match analyze_jwt(&self.jwt_input) {
            Ok(j) => {
                ui.columns(2, |cols| {
                    card_frame(p).show(&mut cols[0], |ui| {
                        ui.label(RichText::new("Header").strong());
                        ui.label(RichText::new(&j.header_json).monospace().size(12.0));
                    });
                    card_frame(p).show(&mut cols[1], |ui| {
                        ui.label(RichText::new("Payload").strong());
                        ui.label(RichText::new(&j.payload_json).monospace().size(12.0));
                    });
                });
                card_frame(p).show(ui, |ui| {
                    ui.label(RichText::new("Linter Findings").strong());
                    if j.findings.is_empty() {
                        badge(ui, "CLEAN", p.ok);
                    } else {
                        for f in &j.findings {
                            ui.horizontal(|ui| {
                                badge(ui, f.severity, severity_color(p, f.severity));
                                ui.label(&f.message);
                            });
                        }
                    }
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("HS256 Secret:");
                        ui.text_edit_singleline(&mut self.jwt_secret);
                        if ui.button("Verify HS256").clicked() {
                            self.jwt_verify_status = match verify_jwt_hs256(&self.jwt_input, &self.jwt_secret) {
                                Ok(true) => "VALID: Chữ ký HS256 hợp lệ.".into(),
                                Ok(false) => "INVALID: Chữ ký HS256 không khớp.".into(),
                                Err(e) => e,
                            };
                        }
                    });
                    if !self.jwt_verify_status.is_empty() {
                        ui.label(RichText::new(&self.jwt_verify_status).color(p.accent));
                    }
                });
            }
            Err(e) => {
                ui.label(RichText::new(e).color(p.err));
            }
        }
    }

    fn ui_codec_cidr(&mut self, ui: &mut egui::Ui, p: &ThemePalette, actions: &mut Vec<OsAction>) {
        card_frame(p).show(ui, |ui| {
            ui.label(RichText::new("Multi-Codec Pipeline").strong());
            ui.add_sized([ui.available_width(), 44.0], egui::TextEdit::multiline(&mut self.codec_in));
            ui.horizontal_wrapped(|ui| {
                if ui.small_button("B64 Enc").clicked() {
                    self.codec_out = b64_encode(&self.codec_in);
                }
                if ui.small_button("B64 Dec").clicked() {
                    self.codec_out = b64_decode(&self.codec_in).unwrap_or_else(|e| e);
                }
                if ui.small_button("B64URL Enc").clicked() {
                    self.codec_out = b64url_encode(&self.codec_in);
                }
                if ui.small_button("B64URL Dec").clicked() {
                    self.codec_out = b64url_decode(&self.codec_in).unwrap_or_else(|e| e);
                }
                if ui.small_button("Hex Enc").clicked() {
                    self.codec_out = hex_encode(&self.codec_in);
                }
                if ui.small_button("Hex Dec").clicked() {
                    self.codec_out = hex_decode(&self.codec_in).unwrap_or_else(|e| e);
                }
                if ui.small_button("URL Enc").clicked() {
                    self.codec_out = url_encode(&self.codec_in);
                }
                if ui.small_button("URL Dec").clicked() {
                    self.codec_out = url_decode(&self.codec_in);
                }
            });
            ui.add_sized([ui.available_width(), 44.0], egui::TextEdit::multiline(&mut self.codec_out).font(egui::TextStyle::Monospace));
        });

        ui.add_space(6.0);
        ui.columns(2, |cols| {
            card_frame(p).show(&mut cols[0], |ui| {
                ui.label(RichText::new("CSPRNG Password & Entropy").strong());
                ui.horizontal(|ui| {
                    ui.add(egui::Slider::new(&mut self.pwd_len, 8..=64).text("Len"));
                    if ui.button("Generate").clicked() {
                        self.pwd_val = generate_secure_password(self.pwd_len, true, true, true, true);
                    }
                    if ui.small_button("Copy").clicked() {
                        ui.ctx().copy_text(self.pwd_val.clone());
                        actions.push(OsAction::Toast("Copied password".into(), ToastKind::Ok));
                    }
                });
                ui.text_edit_singleline(&mut self.pwd_val);
                let st = analyze_password(&self.pwd_val);
                ui.label(format!("Len: {} | Pool: {} | Strength: {} | Theoretical: {:.1}b | Shannon: {:.1}b", st.length, st.pool_size, st.strength, st.entropy_bits, st.shannon_bits));
                if !st.warnings.is_empty() {
                    ui.label(RichText::new(st.warnings.join(" · ")).color(p.warn).size(11.5));
                }
            });

            card_frame(p).show(&mut cols[1], |ui| {
                ui.label(RichText::new("IPv4 CIDR Calculator").strong());
                ui.text_edit_singleline(&mut self.cidr_in);
                match calculate_cidr(&self.cidr_in) {
                    Ok(c) => {
                        ui.label(RichText::new(format!(
                            "Input: {}/{} -> Net: {} | Bcast: {}\nMask: {} | Wildcard: {}\nHosts: {}/{} ({} - {})\nClass {} | {} | BinMask: {}",
                            c.input_ip,
                            c.prefix,
                            c.network,
                            c.broadcast,
                            c.mask,
                            c.wildcard,
                            c.usable_hosts,
                            c.total_addresses,
                            c.first_host,
                            c.last_host,
                            c.ip_class,
                            if c.is_private { "Private/RFC1918" } else { "Public" },
                            c.binary_mask
                        )).monospace().size(11.5));
                    }
                    Err(e) => {
                        ui.label(RichText::new(e).color(p.err));
                    }
                }
            });
        });
    }
}
