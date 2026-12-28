use serde::Serialize;
#[cfg(target_os = "linux")]
use std::collections::HashSet;
#[cfg(target_os = "linux")]
use std::fs;

#[allow(dead_code)]
const AI_ORIGIN_MARKERS: &[&str] = &[
    "antigravity",
    "claude",
    "cursor",
    "codex",
    "windsurf",
    "mcp",
    "npx",
    "uvx",
    "ollama",
];

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize)]
pub struct ProcNode {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub exe: String,
    pub cmdline: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize)]
pub struct ProcessLineage {
    pub chain: Vec<ProcNode>,
    pub summary: String,
    pub ai_origin: Option<String>,
}

#[cfg(target_os = "linux")]
fn read_proc_node(pid: u32) -> Option<ProcNode> {
    let base = format!("/proc/{pid}");
    let stat = fs::read_to_string(format!("{base}/stat")).ok()?;
    // Parse ppid after the final ')' of comm field to handle spaces/parens in comm
    let after_comm = stat.rsplit_once(')')?.1;
    let mut fields = after_comm.split_whitespace();
    let _state = fields.next()?;
    let ppid: u32 = fields.next()?.parse().ok()?;

    let comm = fs::read_to_string(format!("{base}/comm"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let exe = fs::read_link(format!("{base}/exe"))
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let cmdline = fs::read(format!("{base}/cmdline"))
        .map(|b| {
            String::from_utf8_lossy(&b)
                .replace('\0', " ")
                .trim()
                .chars()
                .take(180)
                .collect()
        })
        .unwrap_or_default();

    Some(ProcNode {
        pid,
        ppid,
        comm,
        exe,
        cmdline,
    })
}

#[cfg(target_os = "linux")]
pub fn inspect_pid(pid: u32) -> ProcessLineage {
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut cur = pid;

    for _ in 0..12 {
        if cur == 0 || !visited.insert(cur) {
            break;
        }
        let Some(node) = read_proc_node(cur) else {
            break;
        };
        let next = node.ppid;
        chain.push(node);
        if cur == 1 || next == cur {
            break;
        }
        cur = next;
    }

    chain.reverse();

    let mut ai_origin = None;
    for n in &chain {
        let haystack = format!("{} {} {}", n.comm, n.exe, n.cmdline).to_lowercase();
        if let Some(hit) = AI_ORIGIN_MARKERS.iter().find(|m| haystack.contains(*m)) {
            ai_origin = Some((*hit).to_string());
            break;
        }
    }

    let summary = chain
        .iter()
        .map(|n| format!("{}({})", n.comm, n.pid))
        .collect::<Vec<_>>()
        .join(" -> ");

    ProcessLineage {
        chain,
        summary,
        ai_origin,
    }
}

#[allow(dead_code)]
#[cfg(not(target_os = "linux"))]
pub fn inspect_pid(pid: u32) -> ProcessLineage {
    let _ = AI_ORIGIN_MARKERS;
    ProcessLineage {
        chain: vec![ProcNode {
            pid,
            ppid: 0,
            comm: "unknown".to_string(),
            exe: String::new(),
            cmdline: String::new(),
        }],
        summary: format!("pid({pid})"),
        ai_origin: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_current_process_lineage() {
        let pid = std::process::id();
        let lineage = inspect_pid(pid);
        assert!(!lineage.chain.is_empty());
        assert!(lineage.chain.iter().any(|n| n.pid == pid));
        assert!(!lineage.summary.is_empty());
    }
}
