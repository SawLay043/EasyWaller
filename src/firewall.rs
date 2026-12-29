use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const RULE_PREFIX: &str = "[Easy Waller] ";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockDirection {
    Both,
    OutboundOnly,
    InboundOnly,
}

impl BlockDirection {
    pub fn label(self) -> &'static str {
        match self {
            BlockDirection::Both => "Both (In + Out)",
            BlockDirection::OutboundOnly => "Outbound Only",
            BlockDirection::InboundOnly => "Inbound Only",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuleRef {
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct ManagedProgram {
    pub display_name: String,
    pub program_path: String,
    pub inbound: Option<RuleRef>,
    pub outbound: Option<RuleRef>,
}

impl ManagedProgram {
    pub fn is_fully_blocked(&self) -> bool {
        let in_ok = self.inbound.as_ref().is_some_and(|r| r.enabled);
        let out_ok = self.outbound.as_ref().is_some_and(|r| r.enabled);
        in_ok && out_ok
    }

    pub fn is_any_enabled(&self) -> bool {
        self.inbound.as_ref().is_some_and(|r| r.enabled)
            || self.outbound.as_ref().is_some_and(|r| r.enabled)
    }

    pub fn all_rule_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        if let Some(r) = &self.inbound {
            names.push(r.name.clone());
        }
        if let Some(r) = &self.outbound {
            names.push(r.name.clone());
        }
        names
    }
}

#[derive(Debug, Deserialize)]
struct RawFirewallRule {
    name: String,
    program: String,
    direction: String,
    enabled: bool,
    #[allow(dead_code)]
    action: String,
}

fn hidden_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Checks whether the current process has Administrator privileges.
pub fn is_elevated() -> bool {
    let output = hidden_command("net").arg("session").output();
    match output {
        Ok(out) => out.status.success(),
        Err(_) => false,
    }
}

/// Relaunches the current executable with UAC elevation ("Run as Administrator").
pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Failed to locate executable: {e}"))?;
    let exe_str = exe.to_string_lossy().replace('\'', "''");
    let script = format!("Start-Process -FilePath '{}' -Verb RunAs", exe_str);

    let output = hidden_command("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &script])
        .output()
        .map_err(|e| format!("Failed to launch UAC prompt: {e}"))?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            "Elevation cancelled or failed.".to_string()
        } else {
            stderr
        })
    }
}

/// Normalizes a Windows path for netsh (no `\\?\` prefix, backslashes).
pub fn normalize_program_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
}

fn short_hash(input: &str) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for b in input.to_ascii_lowercase().bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("{:04x}", hash & 0xffff)
}

/// Parses a Windows Defender Firewall registry rule string (pipe-delimited `Key=Value` pairs).
/// Returns `Some(RawFirewallRule)` only if `Name` starts with `RULE_PREFIX`.
fn parse_registry_rule(value: &str) -> Option<RawFirewallRule> {
    let mut name: Option<&str> = None;
    let mut program: &str = "";
    let mut direction: &str = "";
    let mut enabled = false;
    let mut action: &str = "";

    for part in value.split('|') {
        if let Some((k, v)) = part.split_once('=') {
            if k.eq_ignore_ascii_case("Name") {
                name = Some(v);
            } else if k.eq_ignore_ascii_case("App") {
                program = v;
            } else if k.eq_ignore_ascii_case("Dir") {
                direction = v;
            } else if k.eq_ignore_ascii_case("Active") {
                enabled = v.eq_ignore_ascii_case("TRUE");
            } else if k.eq_ignore_ascii_case("Action") {
                action = v;
            }
        }
    }

    let name = name?;
    if !name.starts_with(RULE_PREFIX) {
        return None;
    }

    Some(RawFirewallRule {
        name: name.to_string(),
        program: program.to_string(),
        direction: direction.to_string(),
        enabled,
        action: action.to_string(),
    })
}

fn group_raw_rules(raw_rules: Vec<RawFirewallRule>) -> Vec<ManagedProgram> {
    let mut grouped: BTreeMap<String, ManagedProgram> = BTreeMap::new();

    for rule in raw_rules {
        let norm_path = if rule.program.is_empty() {
            rule.name.clone()
        } else {
            rule.program.replace('/', "\\")
        };
        let key = norm_path.to_ascii_lowercase();

        let display_name = Path::new(&norm_path)
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                rule.name
                    .trim_start_matches(RULE_PREFIX)
                    .trim_end_matches(" [IN]")
                    .trim_end_matches(" [OUT]")
                    .to_string()
            });

        let entry = grouped.entry(key).or_insert_with(|| ManagedProgram {
            display_name,
            program_path: norm_path.clone(),
            inbound: None,
            outbound: None,
        });

        let rule_ref = RuleRef {
            name: rule.name,
            enabled: rule.enabled,
        };

        match rule.direction.to_ascii_lowercase().as_str() {
            "in" | "inbound" => entry.inbound = Some(rule_ref),
            "out" | "outbound" => entry.outbound = Some(rule_ref),
            _ => {}
        }
    }

    let mut programs: Vec<ManagedProgram> = grouped.into_values().collect();
    programs.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
            .then_with(|| a.program_path.cmp(&b.program_path))
    });

    programs
}

#[cfg(windows)]
mod win_registry {
    use super::{parse_registry_rule, RawFirewallRule};

    type Hkey = isize;

    const HKEY_LOCAL_MACHINE: Hkey = 0x8000_0002_u32 as i32 as isize;
    const KEY_READ: u32 = 0x0002_0019;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_MORE_DATA: u32 = 234;
    const ERROR_NO_MORE_ITEMS: u32 = 259;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;

    const FIREWALL_RULES_SUBKEY: &str =
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            h_key: Hkey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut Hkey,
        ) -> u32;

        fn RegEnumValueW(
            h_key: Hkey,
            dw_index: u32,
            lp_value_name: *mut u16,
            lpcch_value_name: *mut u32,
            lp_reserved: *const u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> u32;

        fn RegCloseKey(h_key: Hkey) -> u32;
    }

    struct RegKeyGuard(Hkey);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    pub fn read_easy_waller_rules() -> Result<Vec<RawFirewallRule>, String> {
        let subkey_utf16: Vec<u16> = FIREWALL_RULES_SUBKEY
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut hkey: Hkey = 0;
        let open_status = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey_utf16.as_ptr(),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if open_status != ERROR_SUCCESS {
            return Err(format!(
                "RegOpenKeyExW failed with Win32 error {open_status}"
            ));
        }
        let _guard = RegKeyGuard(hkey);

        let mut name_buf: Vec<u16> = vec![0u16; 512];
        let mut data_buf: Vec<u8> = vec![0u8; 4096];
        let mut utf16_scratch: Vec<u16> = Vec::with_capacity(512);
        let mut rules = Vec::new();
        let mut index: u32 = 0;

        loop {
            let mut name_len: u32 = name_buf.len() as u32;
            let mut data_len: u32 = data_buf.len() as u32;
            let mut reg_type: u32 = 0;

            let status = unsafe {
                RegEnumValueW(
                    hkey,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null(),
                    &mut reg_type,
                    data_buf.as_mut_ptr(),
                    &mut data_len,
                )
            };

            match status {
                ERROR_SUCCESS => {
                    if reg_type == REG_SZ || reg_type == REG_EXPAND_SZ {
                        let byte_len = (data_len as usize).min(data_buf.len());
                        utf16_scratch.clear();
                        for chunk in data_buf[..byte_len].chunks_exact(2) {
                            utf16_scratch.push(u16::from_le_bytes([chunk[0], chunk[1]]));
                        }
                        while utf16_scratch.last() == Some(&0) {
                            utf16_scratch.pop();
                        }
                        let val = String::from_utf16_lossy(&utf16_scratch);
                        if let Some(rule) = parse_registry_rule(&val) {
                            rules.push(rule);
                        }
                    }
                    index += 1;
                }
                ERROR_MORE_DATA => {
                    let needed_data = data_len as usize;
                    if needed_data > data_buf.len() {
                        data_buf.resize(needed_data, 0);
                    } else if name_buf.len() < 32_768 {
                        name_buf.resize(name_buf.len() * 2, 0);
                    } else {
                        return Err(format!(
                            "Registry value at index {index} exceeded buffer limits"
                        ));
                    }
                }
                ERROR_NO_MORE_ITEMS => break,
                err => {
                    return Err(format!(
                        "RegEnumValueW failed at index {index} with Win32 error {err}"
                    ));
                }
            }
        }

        Ok(rules)
    }
}

/// Fast path: reads Windows Defender Firewall rules directly from the Windows Registry.
fn list_rules_registry() -> Result<Vec<ManagedProgram>, String> {
    #[cfg(windows)]
    {
        let raw_rules = win_registry::read_easy_waller_rules()?;
        Ok(group_raw_rules(raw_rules))
    }
    #[cfg(not(windows))]
    {
        Err("Windows Registry firewall query is only supported on Windows.".to_string())
    }
}

/// Lists all Windows Firewall rules created by Easy Waller, grouped by executable path.
/// Uses the fast Windows Registry reader first, falling back to PowerShell only on failure.
pub fn list_rules() -> Result<Vec<ManagedProgram>, String> {
    match list_rules_registry() {
        Ok(programs) => Ok(programs),
        Err(_) => list_rules_powershell(),
    }
}

/// Fallback path: queries Windows Firewall via PowerShell cmdlets.
fn list_rules_powershell() -> Result<Vec<ManagedProgram>, String> {
    let script = r#"
$rules = Get-NetFirewallRule -DisplayName '[Easy Waller]*' -ErrorAction SilentlyContinue
if (-not $rules) { '[]'; exit 0 }
$result = foreach ($r in $rules) {
    $app = $r | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue
    [PSCustomObject]@{
        name      = [string]$r.DisplayName
        program   = if ($app -and $app.Program) { [string]$app.Program } else { '' }
        direction = $r.Direction.ToString()
        enabled   = ($r.Enabled.ToString() -eq 'True')
        action    = $r.Action.ToString()
    }
}
ConvertTo-Json -InputObject @($result) -Compress
"#;

    let output = hidden_command("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            script,
        ])
        .output()
        .map_err(|e| format!("Failed to query Windows Firewall: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!("PowerShell firewall query failed: {stderr}"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if stdout.is_empty() || stdout == "[]" || stdout == "null" {
        return Ok(Vec::new());
    }

    let raw_rules: Vec<RawFirewallRule> = if stdout.starts_with('[') {
        serde_json::from_str(&stdout)
            .map_err(|e| format!("Failed to parse firewall rules JSON: {e}"))?
    } else {
        let single: RawFirewallRule = serde_json::from_str(&stdout)
            .map_err(|e| format!("Failed to parse firewall rule JSON: {e}"))?;
        vec![single]
    };

    Ok(group_raw_rules(raw_rules))
}

fn run_netsh(args: &[String]) -> Result<(), String> {
    let output = hidden_command("netsh")
        .args(args)
        .output()
        .map_err(|e| format!("Failed to run netsh: {e}"))?;

    if output.status.success() {
        Ok(())
    } else {
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err(if detail.is_empty() {
            "netsh command failed (Administrator privileges required).".to_string()
        } else {
            detail
        })
    }
}

fn build_rule_base_name(path: &Path, existing: &[ManagedProgram]) -> String {
    let norm = normalize_program_path(path);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Program");

    // Check if another different executable already uses the same file stem.
    let stem_collision = existing.iter().any(|p| {
        !p.program_path.eq_ignore_ascii_case(&norm)
            && Path::new(&p.program_path)
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case(stem))
    });

    if stem_collision {
        format!("{RULE_PREFIX}{stem} ({})", short_hash(&norm))
    } else {
        format!("{RULE_PREFIX}{stem}")
    }
}

/// Adds Inbound and/or Outbound block rules for a single program.
pub fn block_program(
    path: &Path,
    direction: BlockDirection,
    existing: &[ManagedProgram],
) -> Result<(), String> {
    let norm_path = normalize_program_path(path);

    // If this exact program already has Easy Waller rules, remove the directions we are about to add
    // so we never leave duplicate rules behind.
    if let Some(prev) = existing
        .iter()
        .find(|p| p.program_path.eq_ignore_ascii_case(&norm_path))
    {
        if matches!(direction, BlockDirection::Both | BlockDirection::InboundOnly) {
            if let Some(r) = &prev.inbound {
                let _ = delete_rule_by_name(&r.name);
            }
        }
        if matches!(direction, BlockDirection::Both | BlockDirection::OutboundOnly) {
            if let Some(r) = &prev.outbound {
                let _ = delete_rule_by_name(&r.name);
            }
        }
    }

    let base_name = build_rule_base_name(path, existing);

    if matches!(direction, BlockDirection::Both | BlockDirection::InboundOnly) {
        let name = format!("{base_name} [IN]");
        add_block_rule(&name, "in", &norm_path)?;
    }

    if matches!(direction, BlockDirection::Both | BlockDirection::OutboundOnly) {
        let name = format!("{base_name} [OUT]");
        add_block_rule(&name, "out", &norm_path)?;
    }

    Ok(())
}

fn add_block_rule(rule_name: &str, dir: &str, program_path: &str) -> Result<(), String> {
    let args = vec![
        "advfirewall".to_string(),
        "firewall".to_string(),
        "add".to_string(),
        "rule".to_string(),
        format!("name={rule_name}"),
        format!("dir={dir}"),
        "action=block".to_string(),
        format!("program={program_path}"),
        "enable=yes".to_string(),
        "profile=any".to_string(),
    ];
    run_netsh(&args)
}

fn delete_rule_by_name(rule_name: &str) -> Result<(), String> {
    let args = vec![
        "advfirewall".to_string(),
        "firewall".to_string(),
        "delete".to_string(),
        "rule".to_string(),
        format!("name={rule_name}"),
    ];
    run_netsh(&args)
}

fn set_rule_enabled_by_name(rule_name: &str, enabled: bool) -> Result<(), String> {
    let args = vec![
        "advfirewall".to_string(),
        "firewall".to_string(),
        "set".to_string(),
        "rule".to_string(),
        format!("name={rule_name}"),
        "new".to_string(),
        format!("enable={}", if enabled { "yes" } else { "no" }),
    ];
    run_netsh(&args)
}

/// Enables or disables all Easy Waller rules for a program.
pub fn set_program_enabled(program: &ManagedProgram, enabled: bool) -> Result<(), String> {
    let names = program.all_rule_names();
    if names.is_empty() {
        return Ok(());
    }
    for name in names {
        set_rule_enabled_by_name(&name, enabled)?;
    }
    Ok(())
}

/// Removes all Easy Waller rules for a program.
pub fn remove_program(program: &ManagedProgram) -> Result<(), String> {
    let names = program.all_rule_names();
    for name in names {
        delete_rule_by_name(&name)?;
    }
    Ok(())
}

/// Blocks multiple programs in one go, returning (succeeded_count, errors).
pub fn block_programs_batch(
    paths: &[PathBuf],
    direction: BlockDirection,
) -> (usize, Vec<String>) {
    let mut existing = list_rules().unwrap_or_default();
    let mut succeeded = 0usize;
    let mut errors = Vec::new();

    for path in paths {
        match block_program(path, direction, &existing) {
            Ok(()) => {
                succeeded += 1;
                // Keep collision check accurate during batch
                let norm = normalize_program_path(path);
                if !existing
                    .iter()
                    .any(|p| p.program_path.eq_ignore_ascii_case(&norm))
                {
                    existing.push(ManagedProgram {
                        display_name: path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("Program")
                            .to_string(),
                        program_path: norm,
                        inbound: None,
                        outbound: None,
                    });
                }
            }
            Err(e) => {
                errors.push(format!("{}: {e}", path.display()));
            }
        }
    }

    (succeeded, errors)
}

/// Opens Windows File Explorer with the executable selected.
pub fn reveal_in_explorer(program_path: &str) {
    let _ = Command::new("explorer.exe")
        .arg(format!("/select,{program_path}"))
        .spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_easy_waller_registry_rules() {
        let in_str = "v2.31|Action=Block|Active=TRUE|Dir=In|App=C:\\Path\\To\\App.exe|Name=[Easy Waller] App [IN]|";
        let out_str = "v2.33|Action=Block|Active=false|Dir=Out|App=c:\\path\\to\\app.exe|Name=[Easy Waller] App [OUT]|";
        let other_str = "v2.33|Action=Allow|Active=TRUE|Dir=Out|App=C:\\Windows\\System32\\svchost.exe|Name=@FirewallAPI.dll,-32765|";

        let r_in = parse_registry_rule(in_str).expect("should parse Easy Waller inbound rule");
        assert_eq!(r_in.name, "[Easy Waller] App [IN]");
        assert_eq!(r_in.program, r"C:\Path\To\App.exe");
        assert_eq!(r_in.direction, "In");
        assert!(r_in.enabled);
        assert_eq!(r_in.action, "Block");

        let r_out = parse_registry_rule(out_str).expect("should parse Easy Waller outbound rule");
        assert_eq!(r_out.name, "[Easy Waller] App [OUT]");
        assert_eq!(r_out.direction, "Out");
        assert!(!r_out.enabled);

        assert!(parse_registry_rule(other_str).is_none());

        let grouped = group_raw_rules(vec![r_in, r_out]);
        assert_eq!(grouped.len(), 1);
        let prog = &grouped[0];
        assert_eq!(prog.display_name, "App.exe");
        assert_eq!(prog.program_path, r"C:\Path\To\App.exe");
        assert!(prog.inbound.as_ref().is_some_and(|r| r.enabled));
        assert!(prog.outbound.as_ref().is_some_and(|r| !r.enabled));
        assert!(!prog.is_fully_blocked());
        assert!(prog.is_any_enabled());
    }

    #[test]
    fn parses_rule_with_equals_in_path_and_sorts_programs() {
        let b_rule = "v2.33|Action=Block|Active=TRUE|Dir=Out|App=D:\\Tools\\dir=1\\Zeta.exe|Name=[Easy Waller] Zeta [OUT]|";
        let a_rule = "v2.33|Action=Block|Active=TRUE|Dir=In|App=C:\\Apps\\alpha.exe|Name=[Easy Waller] alpha [IN]|";

        let raw = vec![
            parse_registry_rule(b_rule).unwrap(),
            parse_registry_rule(a_rule).unwrap(),
        ];
        let programs = group_raw_rules(raw);
        assert_eq!(programs.len(), 2);
        assert_eq!(programs[0].display_name, "alpha.exe");
        assert_eq!(programs[1].display_name, "Zeta.exe");
        assert_eq!(programs[1].program_path, r"D:\Tools\dir=1\Zeta.exe");
    }

    #[cfg(windows)]
    #[test]
    fn reads_windows_firewall_registry_fast() {
        let start = std::time::Instant::now();
        let result = list_rules_registry();
        let elapsed = start.elapsed();
        let programs = result.expect("Windows Firewall registry key should be readable");
        eprintln!(
            "list_rules_registry() returned {} Easy Waller program(s) in {:.2} ms",
            programs.len(),
            elapsed.as_secs_f64() * 1000.0
        );
    }
}
