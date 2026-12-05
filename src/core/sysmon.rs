use std::collections::{HashMap, VecDeque};
use std::process::Command;
use sysinfo::{Networks, Pid, ProcessesToUpdate, System};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Debug)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f32,
    pub mem_mb: f64,
    pub exe_path: String,
}

#[derive(Clone, Debug)]
pub struct SocketEntry {
    pub proto: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub state: String,
    pub pid: u32,
    pub process_name: String,
}

#[derive(Clone, Debug)]
pub struct SysSnapshot {
    pub cpu_global: f32,
    pub cpu_cores: Vec<f32>,
    pub mem_used_gb: f64,
    pub mem_total_gb: f64,
    pub mem_pct: f32,
    pub swap_used_gb: f64,
    pub swap_total_gb: f64,
    pub proc_count: usize,
    pub rx_kbps: f64,
    pub tx_kbps: f64,
    pub processes: Vec<ProcessEntry>,
}

pub struct SysMonitor {
    sys: System,
    networks: Networks,
    pub cpu_history: VecDeque<f32>,
    pub ram_history: VecDeque<f32>,
    pub sockets: Vec<SocketEntry>,
}

impl SysMonitor {
    pub fn new() -> Self {
        let mut sys = System::new_all();
        sys.refresh_all();
        let networks = Networks::new_with_refreshed_list();
        Self {
            sys,
            networks,
            cpu_history: VecDeque::from(vec![0.0; 60]),
            ram_history: VecDeque::from(vec![0.0; 60]),
            sockets: Vec::new(),
        }
    }

    pub fn sample(&mut self, elapsed_secs: f64) -> SysSnapshot {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.sys.refresh_processes(ProcessesToUpdate::All, true);
        self.networks.refresh(true);

        let cpu_global = self.sys.global_cpu_usage();
        let cpu_cores: Vec<f32> = self.sys.cpus().iter().map(|c| c.cpu_usage()).collect();

        let total_mem = self.sys.total_memory() as f64;
        let used_mem = self.sys.used_memory() as f64;
        let mem_total_gb = total_mem / 1_073_741_824.0;
        let mem_used_gb = used_mem / 1_073_741_824.0;
        let mem_pct = if total_mem > 0.0 {
            ((used_mem / total_mem) * 100.0) as f32
        } else {
            0.0
        };

        let swap_total_gb = (self.sys.total_swap() as f64) / 1_073_741_824.0;
        let swap_used_gb = (self.sys.used_swap() as f64) / 1_073_741_824.0;

        if self.cpu_history.len() >= 60 {
            self.cpu_history.pop_front();
        }
        self.cpu_history.push_back(cpu_global);

        if self.ram_history.len() >= 60 {
            self.ram_history.pop_front();
        }
        self.ram_history.push_back(mem_pct);

        let mut rx_bytes: u64 = 0;
        let mut tx_bytes: u64 = 0;
        for (_name, net) in &self.networks {
            rx_bytes += net.received();
            tx_bytes += net.transmitted();
        }
        let secs = elapsed_secs.max(0.2);
        let rx_kbps = (rx_bytes as f64 / 1024.0) / secs;
        let tx_kbps = (tx_bytes as f64 / 1024.0) / secs;

        let mut processes: Vec<ProcessEntry> = self
            .sys
            .processes()
            .values()
            .map(|p| ProcessEntry {
                pid: p.pid().as_u32(),
                name: p.name().to_string_lossy().into_owned(),
                cpu_pct: p.cpu_usage(),
                mem_mb: (p.memory() as f64) / 1_048_576.0,
                exe_path: p
                    .exe()
                    .map(|e| e.display().to_string())
                    .unwrap_or_default(),
            })
            .collect();

        processes.sort_by(|a, b| {
            b.cpu_pct
                .partial_cmp(&a.cpu_pct)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.mem_mb.partial_cmp(&a.mem_mb).unwrap_or(std::cmp::Ordering::Equal))
        });

        let proc_count = processes.len();

        SysSnapshot {
            cpu_global,
            cpu_cores,
            mem_used_gb,
            mem_total_gb,
            mem_pct,
            swap_used_gb,
            swap_total_gb,
            proc_count,
            rx_kbps,
            tx_kbps,
            processes,
        }
    }

    pub fn refresh_sockets(&mut self) {
        let mut pid_map = HashMap::new();
        for p in self.sys.processes().values() {
            pid_map.insert(p.pid().as_u32(), p.name().to_string_lossy().into_owned());
        }
        self.sockets = query_active_sockets(&pid_map);
    }

    pub fn kill_process(&self, pid: u32) -> Result<(), String> {
        if let Some(p) = self.sys.process(Pid::from_u32(pid)) {
            if p.kill() {
                Ok(())
            } else {
                Err(format!("Không thể dừng tiến trình PID {} (thiếu quyền?)", pid))
            }
        } else {
            Err(format!("Không tìm thấy tiến trình PID {}", pid))
        }
    }
}

pub fn query_active_sockets(pid_map: &HashMap<u32, String>) -> Vec<SocketEntry> {
    let mut cmd = Command::new("netstat");
    cmd.arg("-ano");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = match cmd.output() {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };

    let text = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && (cols[0] == "TCP" || cols[0] == "UDP") {
            if cols[0] == "TCP" && cols.len() >= 5 {
                let pid = cols[4].parse::<u32>().unwrap_or(0);
                out.push(SocketEntry {
                    proto: "TCP".into(),
                    local_addr: cols[1].to_string(),
                    remote_addr: cols[2].to_string(),
                    state: cols[3].to_string(),
                    pid,
                    process_name: pid_map.get(&pid).cloned().unwrap_or_else(|| "-".into()),
                });
            } else if cols[0] == "UDP" && cols.len() >= 4 {
                let pid = cols[3].parse::<u32>().unwrap_or(0);
                out.push(SocketEntry {
                    proto: "UDP".into(),
                    local_addr: cols[1].to_string(),
                    remote_addr: cols[2].to_string(),
                    state: "STATELESS".into(),
                    pid,
                    process_name: pid_map.get(&pid).cloned().unwrap_or_else(|| "-".into()),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysmon_samples_real_os_metrics() {
        let mut mon = SysMonitor::new();
        let snap = mon.sample(1.0);
        assert!(snap.mem_total_gb > 0.1);
        assert!(snap.proc_count > 5);
        mon.refresh_sockets();
        assert!(!mon.sockets.is_empty());
    }
}
