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
    pub inbound: Vec<RuleRef>,
    pub outbound: Vec<RuleRef>,
    pub is_easy_waller: bool,
}

impl ManagedProgram {
    pub fn has_inbound(&self) -> bool {
        !self.inbound.is_empty()
    }

    pub fn has_outbound(&self) -> bool {
        !self.outbound.is_empty()
    }

    pub fn inbound_enabled(&self) -> bool {
        self.inbound.iter().any(|r| r.enabled)
    }

    pub fn outbound_enabled(&self) -> bool {
        self.outbound.iter().any(|r| r.enabled)
    }

    pub fn is_fully_blocked(&self) -> bool {
        self.inbound_enabled() && self.outbound_enabled()
    }

    pub fn is_any_enabled(&self) -> bool {
        self.inbound_enabled() || self.outbound_enabled()
    }

    pub fn all_rule_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        for r in self.inbound.iter().chain(self.outbound.iter()) {
            if !names.iter().any(|n: &String| n.eq_ignore_ascii_case(&r.name)) {
                names.push(r.name.clone());
            }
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

/// Expands Windows `%VAR%` environment variables in a firewall `App=` path.
pub fn expand_env_vars(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        result.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if !var_name.is_empty() {
                if let Ok(val) = std::env::var(var_name) {
                    result.push_str(&val);
                    rest = &after_start[end + 1..];
                    continue;
                }
            }
            result.push('%');
            result.push_str(var_name);
            result.push('%');
            rest = &after_start[end + 1..];
        } else {
            result.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    result.push_str(rest);
    result
}

/// Parses a Windows Defender Firewall registry rule string (pipe-delimited `Key=Value` pairs).
/// Includes all user-defined program block rules (`Action=Block` + non-empty `App=`, excluding
/// built-in Windows `@...` resource-string system rules) as well as all Easy Waller rules.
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
    let is_ew = name.starts_with(RULE_PREFIX);
    if !is_ew {
        // Skip built-in Windows resource-string rules, non-Block rules, and non-app rules.
        if name.starts_with('@')
            || !action.eq_ignore_ascii_case("Block")
            || program.is_empty()
            || program.eq_ignore_ascii_case("System")
        {
            return None;
        }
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
        let expanded = expand_env_vars(&rule.program);
        let norm_path = if expanded.is_empty() {
            rule.name.clone()
        } else {
            expanded.replace('/', "\\")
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

        let is_ew = rule.name.starts_with(RULE_PREFIX);

        let entry = grouped.entry(key).or_insert_with(|| ManagedProgram {
            display_name,
            program_path: norm_path.clone(),
            inbound: Vec::new(),
            outbound: Vec::new(),
            is_easy_waller: is_ew,
        });

        if is_ew {
            entry.is_easy_waller = true;
        }

        let rule_ref = RuleRef {
            name: rule.name,
            enabled: rule.enabled,
        };

        match rule.direction.to_ascii_lowercase().as_str() {
            "in" | "inbound" => entry.inbound.push(rule_ref),
            "out" | "outbound" => entry.outbound.push(rule_ref),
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
$rules = Get-NetFirewallRule -Action Block -ErrorAction SilentlyContinue
if (-not $rules) { '[]'; exit 0 }
$result = foreach ($r in $rules) {
    $dn = [string]$r.DisplayName
    if ($dn.StartsWith('@')) { continue }
    $app = $r | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue
    $prog = if ($app -and $app.Program) { [string]$app.Program } else { '' }
    if ([string]::IsNullOrWhiteSpace($prog) -or $prog -eq 'Any' -or $prog -eq 'System') { continue }
    [PSCustomObject]@{
        name      = $dn
        program   = $prog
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
/// If the program already has existing rules for a requested direction, enables them instead of
/// creating duplicates; adds new `[Easy Waller]` rules for any missing direction.
pub fn block_program(
    path: &Path,
    direction: BlockDirection,
    existing: &[ManagedProgram],
) -> Result<(), String> {
    let norm_path = normalize_program_path(path);
    let prev = existing
        .iter()
        .find(|p| p.program_path.eq_ignore_ascii_case(&norm_path));

    let base_name = build_rule_base_name(path, existing);

    if matches!(direction, BlockDirection::Both | BlockDirection::InboundOnly) {
        if let Some(p) = prev.filter(|p| p.has_inbound()) {
            for r in &p.inbound {
                if !r.enabled {
                    set_rule_enabled_by_name(&r.name, true)?;
                }
            }
        } else {
            let name = format!("{base_name} [IN]");
            add_block_rule(&name, "in", &norm_path)?;
        }
    }

    if matches!(direction, BlockDirection::Both | BlockDirection::OutboundOnly) {
        if let Some(p) = prev.filter(|p| p.has_outbound()) {
            for r in &p.outbound {
                if !r.enabled {
                    set_rule_enabled_by_name(&r.name, true)?;
                }
            }
        } else {
            let name = format!("{base_name} [OUT]");
            add_block_rule(&name, "out", &norm_path)?;
        }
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
                        inbound: Vec::new(),
                        outbound: Vec::new(),
                        is_easy_waller: true,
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
    fn parses_easy_waller_and_existing_user_block_rules() {
        let in_str = "v2.31|Action=Block|Active=TRUE|Dir=In|App=C:\\Path\\To\\App.exe|Name=[Easy Waller] App [IN]|";
        let out_str = "v2.33|Action=Block|Active=false|Dir=Out|App=c:\\path\\to\\app.exe|Name=[Easy Waller] App [OUT]|";
        let user_block_str = "v2.33|Action=Block|Active=TRUE|Dir=Out|App=G:\\Adobe\\Photoshop.exe|Name=Adobe PS 26|";
        let allow_str = "v2.33|Action=Allow|Active=TRUE|Dir=Out|App=C:\\Apps\\browser.exe|Name=My Browser|";
        let builtin_str = "v2.33|Action=Block|Active=TRUE|Dir=Out|App=C:\\Windows\\System32\\svchost.exe|Name=@FirewallAPI.dll,-32765|";

        let r_in = parse_registry_rule(in_str).expect("should parse Easy Waller inbound rule");
        let r_out = parse_registry_rule(out_str).expect("should parse Easy Waller outbound rule");
        let r_user = parse_registry_rule(user_block_str).expect("should parse user block rule");

        assert!(parse_registry_rule(allow_str).is_none());
        assert!(parse_registry_rule(builtin_str).is_none());

        let grouped = group_raw_rules(vec![r_in, r_out, r_user]);
        assert_eq!(grouped.len(), 2);

        let app = grouped.iter().find(|p| p.display_name == "App.exe").unwrap();
        assert!(app.is_easy_waller);
        assert!(app.inbound_enabled());
        assert!(!app.outbound_enabled());
        assert!(!app.is_fully_blocked());
        assert!(app.is_any_enabled());

        let ps = grouped
            .iter()
            .find(|p| p.display_name == "Photoshop.exe")
            .unwrap();
        assert!(!ps.is_easy_waller);
        assert!(!ps.has_inbound());
        assert!(ps.outbound_enabled());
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
