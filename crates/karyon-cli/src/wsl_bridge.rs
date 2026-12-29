#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use std::net::SocketAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WslDistroInfo {
    pub name: String,
    pub state: String,
    pub version: u8,
    pub is_default: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WslBridgePlan {
    pub distro: String,
    pub linux_binary: String,
    pub ext4_state_dir: String,
    pub listen_addr: SocketAddr,
    pub expected_version: String,
    pub wsl_args: Vec<String>,
}

/// Parses `wsl.exe --list --verbose` output (handling Windows UTF-16LE / NUL-padded or UTF-8
/// output cleanly) into structured `WslDistroInfo` entries.
pub fn parse_wsl_list_verbose(raw: &str) -> Vec<WslDistroInfo> {
    let cleaned: String = raw.chars().filter(|&c| c != '\0' && c != '\u{feff}').collect();
    let mut out = Vec::new();
    for line in cleaned.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_default = trimmed.starts_with('*');
        let rest = trimmed.trim_start_matches('*').trim();
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() >= 3
            && let Ok(ver) = parts[2].parse::<u8>()
        {
            out.push(WslDistroInfo {
                name: parts[0].to_owned(),
                state: parts[1].to_owned(),
                version: ver,
                is_default,
            });
        }
    }
    out
}

/// Selects a valid WSL2 distro (rejecting WSL1 because OverlayFS/cgroups require WSL2 kernel)
/// and constructs a safe `karyon up` bridge plan strictly storing state on native Linux ext4
/// (NEVER `/mnt/c` DrvFs!).
pub fn build_wsl_up_plan(
    distros: &[WslDistroInfo],
    preferred_distro: Option<&str>,
    listen_addr: SocketAddr,
    linux_binary: &str,
    ext4_state_dir: &str,
    expected_version: &str,
) -> Result<WslBridgePlan, String> {
    if !ext4_state_dir.starts_with('/') || ext4_state_dir.starts_with("/mnt/") {
        return Err(format!(
            "WSL2 state_dir '{ext4_state_dir}' MUST reside on native Linux ext4 (never /mnt/* DrvFs)"
        ));
    }

    let chosen = if let Some(pref) = preferred_distro {
        distros
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(pref))
            .ok_or_else(|| format!("WSL distro '{pref}' not found"))?
    } else {
        distros
            .iter()
            .find(|d| d.is_default && d.version == 2)
            .or_else(|| distros.iter().find(|d| d.version == 2))
            .ok_or_else(|| "no WSL2 distribution installed".to_owned())?
    };

    if chosen.version != 2 {
        return Err(format!(
            "WSL distro '{}' is WSL{}, but Karyon requires WSL2 for OverlayFS/cgroup isolation",
            chosen.name, chosen.version
        ));
    }

    let wsl_args = vec![
        "-d".to_owned(),
        chosen.name.clone(),
        "--".to_owned(),
        linux_binary.to_owned(),
        "up".to_owned(),
        "--listen".to_owned(),
        listen_addr.to_string(),
        "--state-dir".to_owned(),
        ext4_state_dir.to_owned(),
    ];

    Ok(WslBridgePlan {
        distro: chosen.name.clone(),
        linux_binary: linux_binary.to_owned(),
        ext4_state_dir: ext4_state_dir.to_owned(),
        listen_addr,
        expected_version: expected_version.to_owned(),
        wsl_args,
    })
}

/// Validates that the Linux `karyon --version` inside WSL2 matches the Windows host CLI version.
pub fn verify_version_match(windows_version: &str, linux_version_stdout: &str) -> Result<(), String> {
    let trimmed = linux_version_stdout.trim();
    if trimmed.contains(windows_version) {
        Ok(())
    } else {
        Err(format!(
            "WSL2 Linux karyon version mismatch: expected '{windows_version}', got '{trimmed}'"
        ))
    }
}

/// Executes the Windows -> WSL2 bridge for `karyon up` when running on Windows.
#[cfg(target_os = "windows")]
pub async fn launch_windows_wsl_bridge(
    preferred_distro: Option<&str>,
    listen_addr: SocketAddr,
    linux_binary: &str,
    ext4_state_dir: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;
    use std::time::Duration;

    let list_out = Command::new("wsl.exe")
        .args(["--list", "--verbose"])
        .output()?;
    if !list_out.status.success() {
        return Err("failed to query wsl.exe --list --verbose".into());
    }
    let decoded = String::from_utf8_lossy(&list_out.stdout);
    let distros = parse_wsl_list_verbose(&decoded);
    let win_ver = env!("CARGO_PKG_VERSION");
    let plan = build_wsl_up_plan(
        &distros,
        preferred_distro,
        listen_addr,
        linux_binary,
        ext4_state_dir,
        win_ver,
    )?;

    let ver_out = Command::new("wsl.exe")
        .args(["-d", &plan.distro, "--", &plan.linux_binary, "--version"])
        .output()?;
    if ver_out.status.success() {
        verify_version_match(win_ver, &String::from_utf8_lossy(&ver_out.stdout))?;
    }

    let mut child = tokio::process::Command::new("wsl.exe")
        .args(&plan.wsl_args)
        .spawn()?;

    let health_url = format!("http://{listen_addr}/v1/health");
    let client = reqwest::Client::builder().no_proxy().build()?;
    for _ in 0..40 {
        if let Ok(r) = client.get(&health_url).send().await
            && r.status().is_success()
        {
            println!(
                "karyon WSL2 bridge ready (distro={}, state={}, api=http://{listen_addr})",
                plan.distro, plan.ext4_state_dir
            );
            let _ = child.wait().await;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let _ = child.kill().await;
    Err(format!("timed out waiting for WSL2 karyon API at {health_url}").into())
}
