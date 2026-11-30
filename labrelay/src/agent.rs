use anyhow::{anyhow, bail, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::{sleep, timeout, MissedTickBehavior};

use crate::ctl_request;
use crate::ddns_address;
use crate::minute_stats;

const DEFAULT_AGENT_CONFIG: &str = "/etc/labprobe/agent.json";
const DEFAULT_AGENT_STATE: &str = "/tmp/labprobe/agent-state.json";
const DEFAULT_AGENT_LOG: &str = "/tmp/labprobe/labrelay-agent.log";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AgentConfig {
    pub version: u32,
    pub hub_url: String,
    pub hook_token: String,
    pub router_name: String,
    pub interval_seconds: u64,
    pub status_interval_seconds: u64,
    pub dashboard_interval_seconds: u64,
    pub dashboard_details_interval_seconds: u64,
    pub dashboard_network_interval_seconds: u64,
    pub wireguard_interval_seconds: u64,
    pub relay_socket: String,
    pub state_path: String,
    pub log_path: String,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            version: 1,
            hub_url: String::new(),
            hook_token: String::new(),
            router_name: "router".into(),
            interval_seconds: 15,
            status_interval_seconds: 5,
            dashboard_interval_seconds: 2,
            dashboard_details_interval_seconds: 30,
            dashboard_network_interval_seconds: 60,
            wireguard_interval_seconds: 30,
            relay_socket: "/tmp/labrelay.sock".into(),
            state_path: DEFAULT_AGENT_STATE.into(),
            log_path: DEFAULT_AGENT_LOG.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct AgentState {
    devices: BTreeMap<String, Value>,
    unknown_devices: BTreeMap<String, Value>,
    pending_events: Vec<Value>,
    last_success_at: u64,
    last_error: String,
    last_logged_errors: BTreeMap<String, u64>,
    last_command_at: u64,
    update_state: String,
    update_message: String,
    last_dashboard_fast_at: u64,
    last_dashboard_details_at: u64,
    last_dashboard_network_at: u64,
    last_storage_check_at: u64,
    storage_percent: Option<f64>,
    local_cpu_busy: u64,
    local_cpu_total: u64,
    local_wan_rx: u64,
    local_wan_tx: u64,
    local_rate_at: u64,
    last_dashboard_refresh_nonce: u64,
    last_credentials_refresh_nonce: u64,
    last_wireguard_at: u64,
    wireguard_status: Option<Value>,
    wireguard_revision: u64,
    wireguard_interface: String,
    wireguard_apply_result: Option<Value>,
    wireguard_endpoint_profiles: Vec<crate::wireguard::WireGuardEndpointProfile>,
    last_ddns_address_at: u64,
    ddns_address: Option<Value>,
    last_wan_capability_at: u64,
    wan_capability: Option<Value>,
}

#[derive(Clone, Copy)]
struct FastDashboardMetadata {
    online_devices: usize,
    storage_percent: Option<f64>,
}

const FAST_COMMAND_TIMEOUT: Duration = Duration::from_secs(2);
const FAST_PUSH_TIMEOUT: Duration = Duration::from_secs(2);

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

const MAX_PORTMAP_CLOCK_SKEW_SECONDS: u64 = 120;

fn epoch_distance(left: u64, right: u64) -> u64 {
    left.max(right) - left.min(right)
}

fn command_has_timed_rule(command: &Value) -> bool {
    command
        .get("payload")
        .and_then(|value| value.get("rule"))
        .and_then(|value| value.get("expiresAt"))
        .and_then(Value::as_u64)
        .map(|value| value > 0)
        .unwrap_or(false)
}

fn arg_value(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|x| x == key)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn config_path(args: &[String]) -> PathBuf {
    PathBuf::from(arg_value(args, "--config").unwrap_or_else(|| DEFAULT_AGENT_CONFIG.into()))
}

fn load_config(path: &Path) -> Result<AgentConfig> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut config: AgentConfig =
        serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    // Runtime state and logs are intentionally volatile to avoid router flash wear.
    config.state_path = DEFAULT_AGENT_STATE.into();
    config.log_path = DEFAULT_AGENT_LOG.into();
    if config.hub_url.trim().is_empty() {
        bail!("Hub URL is empty");
    }
    if config.hook_token.trim().is_empty() {
        bail!("HOOK_TOKEN is empty; configure the agent");
    }
    Ok(config)
}

fn save_json(path: &Path, value: &impl Serialize) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    fs::rename(tmp, path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn load_state(path: &Path) -> AgentState {
    fs::read(path)
        .ok()
        .and_then(|x| serde_json::from_slice(&x).ok())
        .unwrap_or_default()
}

fn redact(value: &str, token: &str) -> String {
    if token.is_empty() {
        value.to_string()
    } else {
        value.replace(token, "***")
    }
}

fn log_line(config: &AgentConfig, level: &str, message: &str) {
    let path = Path::new(&config.log_path);
    if fs::metadata(path)
        .map(|x| x.len() >= 256 * 1024)
        .unwrap_or(false)
    {
        let rotated = path.with_extension("log.1");
        let _ = fs::remove_file(&rotated);
        let _ = fs::rename(path, rotated);
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let line = format!(
        "{} {} {}\n",
        now_epoch(),
        level,
        redact(message, &config.hook_token)
    );
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(path) {
        use std::io::Write;
        let _ = file.write_all(line.as_bytes());
    }
}

fn log_limited(
    config: &AgentConfig,
    state: &mut AgentState,
    level: &str,
    key: &str,
    message: &str,
) {
    let now = now_epoch();
    if state
        .last_logged_errors
        .get(key)
        .map(|last| now.saturating_sub(*last) < 300)
        .unwrap_or(false)
    {
        return;
    }
    state.last_logged_errors.insert(key.to_string(), now);
    state
        .last_logged_errors
        .retain(|_, last| now.saturating_sub(*last) < 86_400);
    log_line(config, level, message);
}

fn http_client() -> Result<Client> {
    Ok(Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(12))
        .user_agent(concat!("labrelay/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

async fn response_json(response: reqwest::Response) -> Result<Value> {
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if status.is_success() {
        return Ok(serde_json::from_str(&text).unwrap_or_else(|_| json!({"ok": true})));
    }
    bail!("HTTP {}: {}", status, text.chars().take(160).collect::<String>())
}

async fn post_json_once(
    client: &Client,
    config: &AgentConfig,
    path: &str,
    body: &Value,
) -> Result<Value> {
    let url = format!("{}{}", config.hub_url.trim_end_matches('/'), path);
    let response = client
        .post(&url)
        .header("X-LabProbe-Token", &config.hook_token)
        .json(body)
        .timeout(Duration::from_secs(4))
        .send()
        .await?;
    response_json(response).await
}

async fn post_json(
    client: &Client,
    config: &AgentConfig,
    path: &str,
    body: &Value,
) -> Result<Value> {
    let url = format!("{}{}", config.hub_url.trim_end_matches('/'), path);
    let mut last = None;
    for attempt in 0..3u64 {
        match client
            .post(&url)
            .header("X-LabProbe-Token", &config.hook_token)
            .json(body)
            .send()
            .await
        {
            Ok(response) => {
                let status = response.status();
                if status.is_success() {
                    return response_json(response).await;
                }
                let permanent = status.is_client_error()
                    && status != reqwest::StatusCode::TOO_MANY_REQUESTS;
                let retry_after = response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse::<u64>().ok())
                    .unwrap_or(1 << attempt)
                    .min(30);
                let text = response.text().await.unwrap_or_default();
                last = Some(anyhow!("HTTP {}: {}", status, text.chars().take(160).collect::<String>()));
                if permanent {
                    return Err(last.unwrap());
                }
                if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    if attempt < 2 {
                        sleep(Duration::from_secs(retry_after + attempt)).await;
                    }
                    continue;
                }
            }
            Err(error) => last = Some(error.into()),
        }
        if attempt < 2 {
            sleep(Duration::from_secs(1 << attempt)).await;
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("request failed")))
}

async fn get_json(client: &Client, config: &AgentConfig, path: &str) -> Result<Value> {
    let url = format!("{}{}", config.hub_url.trim_end_matches('/'), path);
    let response = client
        .get(url)
        .header("X-LabProbe-Token", &config.hook_token)
        .send()
        .await?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!(
            "HTTP {}: {}",
            status,
            text.chars().take(160).collect::<String>()
        );
    }
    Ok(serde_json::from_str(&text)?)
}

async fn report_agent_status(
    client: &Client,
    config: &AgentConfig,
    state: &mut AgentState,
) -> Result<()> {
    let now = now_epoch();
    if state.last_wan_capability_at == 0 || now.saturating_sub(state.last_wan_capability_at) >= 120
    {
        state.wan_capability = Some(agent_wan_capability(
            crate::wan::discover_snapshot_cached_async(Duration::from_secs(120)).await,
        ));
        state.last_wan_capability_at = now;
    }
    let capability = state.wan_capability.clone().unwrap_or_else(|| {
        json!({
            "capabilities": [],
            "wanIds": [],
        })
    });
    post_json_once(
        client,
        config,
        "/api/router/agent/status",
        &json!({
            "router": config.router_name,
            "version": env!("CARGO_PKG_VERSION"),
            "architecture": std::env::consts::ARCH,
            "capabilities": capability.get("capabilities").cloned().unwrap_or_else(|| json!([])),
            "wanIds": capability.get("wanIds").cloned().unwrap_or_else(|| json!([])),
            "updateState": if state.update_state.is_empty() { "idle" } else { &state.update_state },
            "message": state.update_message,
        }),
    )
    .await?;
    Ok(())
}

fn agent_wan_capability(discovery: Result<crate::wan::WanSnapshot>) -> Value {
    let snapshot = match discovery {
        Ok(snapshot) => snapshot,
        Err(_) => return json!({"capabilities": [], "wanIds": []}),
    };
    let wan_ids: Vec<String> = snapshot
        .wans
        .iter()
        .filter(|wan| wan.up)
        .map(|wan| wan.wan_id.clone())
        .collect();
    let capabilities = if wan_ids.is_empty() {
        Vec::new()
    } else {
        vec![
            "relay.multiWan",
            "relay.wanTelemetry",
            "relay.perWanTcpSession",
            "relay.wanDdns",
            "relay.wanStun",
        ]
    };
    json!({"capabilities": capabilities, "wanIds": wan_ids})
}

async fn acknowledge_agent_command(
    client: &Client,
    config: &AgentConfig,
    id: &str,
    state: &str,
    message: &str,
) {
    let _ = post_json(
        client,
        config,
        "/api/router/agent/ack",
        &json!({"id": id, "state": state, "message": message}),
    )
    .await;
}

async fn acknowledge_agent_command_result(
    client: &Client,
    config: &AgentConfig,
    id: &str,
    state: &str,
    message: &str,
    result: &Value,
) {
    let _ = post_json(
        client,
        config,
        "/api/router/agent/ack",
        &json!({"id": id, "state": state, "message": message, "result": result}),
    )
    .await;
}

fn path_size(path: &Path) -> u64 {
    let metadata = match fs::symlink_metadata(path) {
        Ok(value) => value,
        Err(_) => return 0,
    };
    if metadata.file_type().is_symlink() || metadata.is_file() {
        return metadata.len();
    }
    if !metadata.is_dir() {
        return 0;
    }
    fs::read_dir(path)
        .ok()
        .into_iter()
        .flat_map(|rows| rows.filter_map(|row| row.ok()))
        .map(|row| path_size(&row.path()))
        .sum()
}

fn remove_cleanup_path(path: &Path) -> Result<u64> {
    if !path.exists() {
        return Ok(0);
    }
    let bytes = path_size(path);
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(bytes)
}

fn readable_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * KB;
    const GB: f64 = 1024.0 * MB;
    let value = bytes as f64;
    if value >= GB {
        format!("{:.2} GB", value / GB)
    } else if value >= MB {
        format!("{:.2} MB", value / MB)
    } else if value >= KB {
        format!("{:.1} KB", value / KB)
    } else {
        format!("{} B", bytes)
    }
}

fn cleanup_agent_files() -> Result<Value> {
    let mut cleaned_items = Vec::new();
    let mut reclaimed_bytes = 0u64;
    let mut errors = Vec::new();

    let backup_root = Path::new("/etc/labprobe/backups");
    let mut backup_count = 0u64;
    let mut backup_bytes = 0u64;
    if let Ok(entries) = fs::read_dir(backup_root) {
        for entry in entries.filter_map(|row| row.ok()) {
            let path = entry.path();
            match remove_cleanup_path(&path) {
                Ok(bytes) => {
                    backup_count += 1;
                    backup_bytes = backup_bytes.saturating_add(bytes);
                }
                Err(error) => errors.push(format!("{}: {}", path.display(), error)),
            }
        }
    }
    if backup_count > 0 {
        reclaimed_bytes = reclaimed_bytes.saturating_add(backup_bytes);
        cleaned_items.push(json!({
            "name": "Agent 备份",
            "count": backup_count,
            "bytes": backup_bytes,
        }));
    }

    let log_root = Path::new("/tmp/labprobe");
    let mut log_count = 0u64;
    let mut log_bytes = 0u64;
    if let Ok(entries) = fs::read_dir(log_root) {
        for entry in entries.filter_map(|row| row.ok()) {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let removable = name.ends_with(".log")
                || name.contains(".log.")
                || name.ends_with(".old")
                || name.ends_with(".tmp");
            if !removable {
                continue;
            }
            match remove_cleanup_path(&path) {
                Ok(bytes) => {
                    log_count += 1;
                    log_bytes = log_bytes.saturating_add(bytes);
                }
                Err(error) => errors.push(format!("{}: {}", path.display(), error)),
            }
        }
    }
    if log_count > 0 {
        reclaimed_bytes = reclaimed_bytes.saturating_add(log_bytes);
        cleaned_items.push(json!({
            "name": "更新与运行日志",
            "count": log_count,
            "bytes": log_bytes,
        }));
    }

    let temp_paths = [
        "/tmp/labprobe-install.sh",
        "/tmp/labrelay.new",
        "/tmp/labrelay.new.sha256",
        "/tmp/labprobe-discovery.json",
        "/tmp/labprobe-found-hub",
        "/tmp/labprobe-cron.old",
        "/tmp/labprobe-cron.new",
    ];
    let mut temp_count = 0u64;
    let mut temp_bytes = 0u64;
    for raw in temp_paths {
        let path = Path::new(raw);
        if !path.exists() {
            continue;
        }
        match remove_cleanup_path(path) {
            Ok(bytes) => {
                temp_count += 1;
                temp_bytes = temp_bytes.saturating_add(bytes);
            }
            Err(error) => errors.push(format!("{}: {}", path.display(), error)),
        }
    }
    if temp_count > 0 {
        reclaimed_bytes = reclaimed_bytes.saturating_add(temp_bytes);
        cleaned_items.push(json!({
            "name": "临时安装文件",
            "count": temp_count,
            "bytes": temp_bytes,
        }));
    }

    Ok(json!({
        "cleanedItems": cleaned_items,
        "reclaimedBytes": reclaimed_bytes,
        "reclaimedText": readable_bytes(reclaimed_bytes),
        "errors": errors,
    }))
}

async fn sync_agent_update(
    client: &Client,
    config: &AgentConfig,
    state: &mut AgentState,
) -> Result<bool> {
    let router = url_encode(&config.router_name);
    let root = get_json(
        client,
        config,
        &format!("/api/router/agent/commands?router={}", router),
    )
    .await?;
    let commands = root
        .get("commands")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for command in commands {
        let action = command.get("action").and_then(Value::as_str).unwrap_or("");
        let id = command.get("id").and_then(Value::as_str).unwrap_or("");
        if action == "cleanup" {
            if id.is_empty() {
                continue;
            }
            acknowledge_agent_command(client, config, id, "accepted", "路由器已领取清理指令").await;
            match cleanup_agent_files() {
                Ok(result) => {
                    let reclaimed = result
                        .get("reclaimedText")
                        .and_then(Value::as_str)
                        .unwrap_or("0 B");
                    let message = format!("清理完成，回收 {}", reclaimed);
                    acknowledge_agent_command_result(
                        client,
                        config,
                        id,
                        "completed",
                        &message,
                        &result,
                    )
                    .await;
                    state.update_state = "cleanup_completed".into();
                    state.update_message = message;
                }
                Err(error) => {
                    acknowledge_agent_command(
                        client,
                        config,
                        id,
                        "failed",
                        &format!("清理失败：{}", error),
                    )
                    .await;
                }
            }
            continue;
        }
        if action != "update" {
            continue;
        }
        let repository_root = command
            .get("repositoryRoot")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim_end_matches('/');
        let installer_url = command
            .get("installerUrl")
            .and_then(Value::as_str)
            .unwrap_or("");
        if id.is_empty()
            || !(repository_root.starts_with("https://") || repository_root.starts_with("http://"))
            || !(installer_url.starts_with("https://") || installer_url.starts_with("http://"))
        {
            acknowledge_agent_command(client, config, id, "failed", "更新指令参数无效").await;
            continue;
        }
        let installer_response = match client.get(installer_url).send().await {
            Ok(response) if response.status().is_success() => response,
            Ok(response) => {
                acknowledge_agent_command(
                    client,
                    config,
                    id,
                    "failed",
                    &format!("安装脚本 HTTP {}", response.status()),
                )
                .await;
                continue;
            }
            Err(error) => {
                acknowledge_agent_command(
                    client,
                    config,
                    id,
                    "failed",
                    &format!("下载安装脚本失败：{}", error),
                )
                .await;
                continue;
            }
        };
        let installer_bytes = match installer_response.bytes().await {
            Ok(bytes) if bytes.starts_with(b"#!/bin/sh") => bytes,
            _ => {
                acknowledge_agent_command(client, config, id, "failed", "安装脚本内容无效").await;
                continue;
            }
        };
        let installer_path = Path::new("/tmp/labprobe-install.sh");
        if let Err(error) = fs::write(installer_path, &installer_bytes)
            .and_then(|_| fs::set_permissions(installer_path, fs::Permissions::from_mode(0o700)))
        {
            acknowledge_agent_command(
                client,
                config,
                id,
                "failed",
                &format!("保存安装脚本失败：{}", error),
            )
            .await;
            continue;
        }
        acknowledge_agent_command(client, config, id, "accepted", "路由器已领取指令，准备升级")
            .await;
        let spawned = Command::new("sh")
            .arg("-c")
            .arg("sleep 2; sh /tmp/labprobe-install.sh upgrade >>/tmp/labprobe/agent-update.log 2>&1")
            .env("LABPROBE_NONINTERACTIVE", "1")
            .env("LABPROBE_UPDATE_ROOT", repository_root)
            .env("LABPROBE_COMMAND_ID", id)
            .env("LABPROBE_COMMAND_HUB_URL", &config.hub_url)
            .env("LABPROBE_COMMAND_HOOK_TOKEN", &config.hook_token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        match spawned {
            Ok(_) => {
                state.update_state = "scheduled".into();
                state.update_message = "升级任务已启动".into();
                return Ok(true);
            }
            Err(error) => {
                acknowledge_agent_command(
                    client,
                    config,
                    id,
                    "failed",
                    &format!("启动升级失败：{}", error),
                )
                .await;
            }
        }
    }
    Ok(false)
}

fn command_output(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("run {}", program))?;
    if !output.status.success() {
        bail!(
            "{} failed: {}",
            program,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn command_json(program: &str, args: &[&str]) -> Result<Value> {
    let raw = command_output(program, args)?;
    parse_command_json(program, &raw)
}

fn parse_command_json(program: &str, raw: &str) -> Result<Value> {
    if raw.trim().is_empty() {
        bail!("{} returned empty JSON", program);
    }
    let root: Value =
        serde_json::from_str(raw.trim()).with_context(|| format!("parse {} JSON", program))?;
    if let Some(code) = root.get("rcode").and_then(Value::as_str) {
        if code != "00000000" {
            bail!("{} returned rcode {}", program, code);
        }
    }
    if root.get("message").and_then(Value::as_str) == Some("success") {
        return Ok(root.get("data").cloned().unwrap_or(Value::Null));
    }
    Ok(root)
}

async fn bounded_command_json(program: &str, args: &[String], deadline: Duration) -> Result<Value> {
    // The fast lane owns this subprocess. A hung vendor command is killed when
    // its bounded output future is dropped, instead of blocking all agent work.
    let mut command = tokio::process::Command::new(program);
    command.args(args);
    command.kill_on_drop(true);
    let output = timeout(deadline, command.output())
        .await
        .context("router fast command timed out")??;
    if !output.status.success() {
        bail!("router fast command failed");
    }
    parse_command_json(program, &String::from_utf8_lossy(&output.stdout))
}

fn numeric_metric(value: Option<&Value>) -> Option<f64> {
    let value = match value? {
        Value::Number(value) => value.as_f64(),
        Value::String(value) => value.trim().trim_end_matches('%').parse().ok(),
        _ => None,
    }?;
    value.is_finite().then_some(value)
}

fn validate_fast_telemetry(fast: &Value) -> Result<()> {
    if !fast.is_object() {
        bail!("router fast payload is not an object");
    }
    let cpu = numeric_metric(fast.get("cpu_usage")).or_else(|| numeric_metric(fast.get("cpuutil")));
    let memory = numeric_metric(fast.get("memutil"));
    let uptime = numeric_metric(fast.get("runtime"));
    if !cpu.is_some_and(|value| (0.0..=100.0).contains(&value))
        || !memory.is_some_and(|value| (0.0..=100.0).contains(&value))
        || !uptime.is_some_and(|value| value >= 0.0)
    {
        bail!("router fast CPU, memory or uptime is missing or invalid");
    }
    if cpu == Some(0.0) && memory == Some(0.0) && uptime == Some(0.0) {
        bail!("router fast returned an all-zero placeholder");
    }
    Ok(())
}

fn has_numeric_metric(value: &Value, keys: &[&str]) -> bool {
    keys.iter()
        .any(|key| numeric_metric(value.get(*key)).is_some_and(|value| value >= 0.0))
}

fn fast_telemetry_with_local_fallback(
    config: &AgentConfig,
    state: &mut AgentState,
    fast: &Value,
    metadata: FastDashboardMetadata,
) -> Value {
    let mut telemetry =
        telemetry_from_fast(fast, metadata.online_devices, metadata.storage_percent);
    let wan = object_path(fast, &["wan_stat", "wan"])
        .or_else(|| object_path(fast, &["wan_stat", "wans"]))
        .unwrap_or(&Value::Null);
    let has_per_wan = !fast_wan_rows(fast).is_empty();
    let missing_upload =
        !has_per_wan && !has_numeric_metric(wan, &["tx_rate_bps", "tx_rate", "up"]);
    let missing_download =
        !has_per_wan && !has_numeric_metric(wan, &["rx_rate_bps", "rx_rate", "down"]);
    let missing_ipv4 = !has_numeric_metric(
        wan,
        &[
            "ipv4_connection_count",
            "ipv4_session_count",
            "ipv4_connections",
            "ipv4_sessions",
            "v4_connection_count",
            "v4_session_count",
            "connection_ipv4",
            "session_ipv4",
        ],
    );
    let missing_ipv6 = !has_numeric_metric(
        wan,
        &[
            "ipv6_connection_count",
            "ipv6_session_count",
            "ipv6_connections",
            "ipv6_sessions",
            "v6_connection_count",
            "v6_session_count",
            "connection_ipv6",
            "session_ipv6",
        ],
    );
    if missing_upload || missing_download || missing_ipv4 || missing_ipv6 {
        let local = local_telemetry_payload(config, state);
        let fallback = &local["telemetry"];
        if missing_upload {
            telemetry["wan"]["uploadBps"] = fallback["wan"]["uploadBps"].clone();
            telemetry["wan"]["totalUploadBytes"] = fallback["wan"]["totalUploadBytes"].clone();
            telemetry["wan"]
                .as_object_mut()
                .unwrap()
                .remove("uploadRaw");
        }
        if missing_download {
            telemetry["wan"]["downloadBps"] = fallback["wan"]["downloadBps"].clone();
            telemetry["wan"]["totalDownloadBytes"] = fallback["wan"]["totalDownloadBytes"].clone();
            telemetry["wan"]
                .as_object_mut()
                .unwrap()
                .remove("downloadRaw");
        }
        if missing_ipv4 {
            telemetry["connections"]["ipv4"] = fallback["connections"]["ipv4"].clone();
        }
        if missing_ipv6 {
            telemetry["connections"]["ipv6"] = fallback["connections"]["ipv6"].clone();
        }
    }
    telemetry
}

async fn collect_fast_dashboard_payload(
    config: &AgentConfig,
    state: &mut AgentState,
    metadata: FastDashboardMetadata,
    command: &(String, Vec<String>),
) -> Result<Value> {
    state.storage_percent = metadata.storage_percent;
    let fast = bounded_command_json(&command.0, &command.1, FAST_COMMAND_TIMEOUT)
        .await
        .and_then(|fast| {
            validate_fast_telemetry(&fast)?;
            Ok(fast)
        });
    let mut payload = match fast {
        Ok(fast) => {
            // Stamp the sample after acquisition, before any HTTP publication.
            let now = now_epoch();
            json!({
                "router": config.router_name,
                "telemetryAt": now,
                "telemetryEpoch": now,
                "telemetry": fast_telemetry_with_local_fallback(config, state, &fast, metadata),
            })
        }
        Err(error) => {
            log_limited(
                config,
                state,
                "WARN",
                "router-fast-local",
                &format!(
                    "eWeb fast unavailable, using local procfs telemetry: {:#}",
                    error
                ),
            );
            local_telemetry_payload(config, state)
        }
    };
    payload["telemetry"]["onlineDeviceCount"] = json!(metadata.online_devices);
    let router = config.router_name.to_ascii_lowercase();
    if router.contains("be50") || router.contains("be5100") {
        if let Some(connections) = payload["telemetry"]["connections"].as_object_mut() {
            connections.remove("ipv6");
            connections.remove("ipv6Half");
        }
    }
    Ok(payload)
}

async fn publish_fast_dashboard(
    client: &Client,
    config: &AgentConfig,
    payload: &Value,
) -> Result<()> {
    // A failed publication is replaced by the next newly acquired sample. Do
    // not retry an old frame through the control plane's 12-second retry loop.
    let response = client
        .post(format!(
            "{}/api/router/dashboard/push",
            config.hub_url.trim_end_matches('/')
        ))
        .header("X-LabProbe-Token", &config.hook_token)
        .json(payload)
        .timeout(Duration::from_secs(4))
        .send()
        .await?;
    if !response.status().is_success() {
        bail!("router fast push HTTP {}", response.status());
    }
    Ok(())
}

async fn fast_dashboard_loop(
    client: Client,
    config: AgentConfig,
    metadata: tokio::sync::watch::Receiver<FastDashboardMetadata>,
    command: (String, Vec<String>),
) {
    let mut state = AgentState::default();
    let mut ticker = tokio::time::interval(Duration::from_secs(
        config.dashboard_interval_seconds.clamp(2, 30),
    ));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        if metadata.has_changed().is_err() {
            break;
        }
        let current = *metadata.borrow();
        let result =
            match collect_fast_dashboard_payload(&config, &mut state, current, &command).await {
                Ok(payload) => publish_fast_dashboard(&client, &config, &payload).await,
                Err(error) => Err(error),
            };
        if let Err(error) = result {
            let message = redact(
                &format!("router fast dashboard: {:#}", error),
                &config.hook_token,
            );
            log_limited(
                &config,
                &mut state,
                "WARN",
                "router-dashboard-fast",
                &message,
            );
        }
    }
}

fn start_fast_dashboard(
    config: &AgentConfig,
    metadata: tokio::sync::watch::Receiver<FastDashboardMetadata>,
) -> Result<std::thread::JoinHandle<()>> {
    start_fast_dashboard_with_command(
        config,
        metadata,
        (
            "dev_sta".into(),
            ["get", "-m", "ws_sysinfo", r#"{"get":"fast"}"#]
                .into_iter()
                .map(str::to_string)
                .collect(),
        ),
    )
}

fn start_fast_dashboard_with_command(
    config: &AgentConfig,
    metadata: tokio::sync::watch::Receiver<FastDashboardMetadata>,
    command: (String, Vec<String>),
) -> Result<std::thread::JoinHandle<()>> {
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(1))
        .timeout(FAST_PUSH_TIMEOUT)
        .user_agent(concat!("labrelay/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let config = config.clone();
    // Vendor shell commands in the control loop are synchronous. A dedicated
    // runtime thread keeps them from occupying the fast worker's executor.
    Ok(std::thread::Builder::new()
        .name("router-fast".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            match runtime {
                Ok(runtime) => {
                    runtime.block_on(fast_dashboard_loop(client, config, metadata, command))
                }
                Err(error) => {
                    log_line(&config, "ERROR", &format!("router fast runtime: {}", error))
                }
            }
        })?)
}

fn number(value: Option<&Value>) -> f64 {
    match value {
        Some(Value::Number(v)) => v.as_f64().unwrap_or(0.0),
        Some(Value::String(v)) => v.trim().trim_end_matches('%').parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn object_path<'a>(root: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut current = root;
    for key in path {
        current = current.get(*key)?;
    }
    Some(current)
}

fn sanitize_config_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut clean = Map::new();
            for (key, child) in map {
                let lower = key.to_ascii_lowercase();
                if [
                    "password",
                    "passwd",
                    "pwd",
                    "secret",
                    "token",
                    "privatekey",
                    "private_key",
                    "username",
                    "account",
                ]
                .iter()
                .any(|needle| lower.contains(needle))
                {
                    continue;
                }
                clean.insert(key.clone(), sanitize_config_value(child));
            }
            Value::Object(clean)
        }
        Value::Array(items) => Value::Array(items.iter().map(sanitize_config_value).collect()),
        _ => value.clone(),
    }
}

fn router_model() -> String {
    for path in ["/tmp/sysinfo/model", "/etc/board.json"] {
        if path.ends_with("model") {
            if let Ok(text) = fs::read_to_string(path) {
                let value = text.trim();
                if !value.is_empty() {
                    return value.to_string();
                }
            }
        }
    }
    command_json("ubus", &["call", "system", "board"])
        .ok()
        .and_then(|root| {
            root.get("model")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default()
}

fn first_optional_number_by_keys(root: &Value, keys: &[&str]) -> Option<f64> {
    match root {
        Value::Object(map) => {
            for key in keys {
                if let Some(value) = map.get(*key) {
                    if matches!(value, Value::Number(_) | Value::String(_)) {
                        return Some(number(Some(value)));
                    }
                }
            }
            map.values()
                .find_map(|child| first_optional_number_by_keys(child, keys))
        }
        Value::Array(items) => items
            .iter()
            .find_map(|child| first_optional_number_by_keys(child, keys)),
        _ => None,
    }
}

fn storage_percent_from_fast(fast: &Value) -> f64 {
    let direct_keys = [
        "diskutil",
        "disk_util",
        "diskUsage",
        "disk_usage",
        "diskUsagePercent",
        "disk_usage_percent",
        "diskPercent",
        "storageutil",
        "storage_util",
        "storageUsage",
        "storage_usage",
        "storagePercent",
        "flashutil",
        "flash_util",
        "flashUsage",
        "flash_usage",
        "romutil",
        "rom_util",
        "romUsage",
        "rom_usage",
        "rootfsutil",
        "rootfs_util",
        "rootfsUsage",
        "rootfs_usage",
    ];
    if let Some(value) = first_optional_number_by_keys(fast, &direct_keys) {
        if (0.0..=100.0).contains(&value) {
            return value;
        }
    }

    let total = first_optional_number_by_keys(
        fast,
        &[
            "disk_total_kb",
            "storage_total_kb",
            "flash_total_kb",
            "rom_total_kb",
            "rootfs_total_kb",
            "diskTotalKb",
            "storageTotalKb",
        ],
    )
    .unwrap_or(0.0);
    if total > 0.0 {
        if let Some(used) = first_optional_number_by_keys(
            fast,
            &[
                "disk_used_kb",
                "storage_used_kb",
                "flash_used_kb",
                "rom_used_kb",
                "rootfs_used_kb",
                "diskUsedKb",
                "storageUsedKb",
            ],
        ) {
            return (used / total * 100.0).clamp(0.0, 100.0);
        }
        if let Some(free) = first_optional_number_by_keys(
            fast,
            &[
                "disk_free_kb",
                "storage_free_kb",
                "flash_free_kb",
                "rom_free_kb",
                "rootfs_free_kb",
                "diskFreeKb",
                "storageFreeKb",
            ],
        ) {
            return ((total - free) / total * 100.0).clamp(0.0, 100.0);
        }
    }
    -1.0
}

fn parse_storage_percent_from_df(raw: &str) -> Option<f64> {
    raw.lines().rev().find_map(|line| {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if columns.len() < 5 {
            return None;
        }
        let mount = columns.last().copied().unwrap_or_default();
        if mount != "/overlay" && mount != "/" {
            return None;
        }
        columns
            .iter()
            .find(|value| value.ends_with('%'))
            .and_then(|value| value.trim_end_matches('%').parse::<f64>().ok())
            .filter(|value| (0.0..=100.0).contains(value))
    })
}

fn storage_percent_from_df() -> Result<f64> {
    let raw =
        command_output("df", &["-h", "/overlay"]).or_else(|_| command_output("df", &["-h"]))?;
    parse_storage_percent_from_df(&raw)
        .ok_or_else(|| anyhow!("df returned no writable overlay usage"))
}

/// EG 线固件（BE50 那类）没有 eWeb 的 ws_sysinfo 采样命令，实时数只能读 procfs/sysfs。
/// 解析函数都吃 &str 以便单测；读不到一律 None，Hub 侧按「没测到」处理而不是 0。
fn parse_local_cpu_percent(raw: &str, prev_busy: u64, prev_total: u64) -> Option<(f64, u64, u64)> {
    let line = raw.lines().next()?;
    let mut fields = line.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let cells: Vec<u64> = fields
        .map(|cell| cell.parse::<u64>().unwrap_or(0))
        .collect();
    if cells.len() < 4 {
        return None;
    }
    let total: u64 = cells.iter().sum();
    let idle = cells[3] + cells.get(4).copied().unwrap_or(0);
    let busy = total.saturating_sub(idle);
    let d_total = total.saturating_sub(prev_total);
    let percent = if prev_total == 0 || d_total == 0 {
        0.0
    } else {
        (busy.saturating_sub(prev_busy)) as f64 / d_total as f64 * 100.0
    };
    Some((percent, busy, total))
}

fn parse_local_memory_percent(raw: &str) -> Option<f64> {
    let mut total = None;
    let mut available = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<f64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            available = rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<f64>().ok());
        }
    }
    let total = total.filter(|value| *value > 0.0)?;
    let available = available?;
    Some(((total - available) / total * 100.0).clamp(0.0, 100.0))
}

fn parse_local_uptime_seconds(raw: &str) -> Option<u64> {
    let secs: f64 = raw.split_whitespace().next()?.parse().ok()?;
    Some(secs as u64)
}

fn parse_local_temperature_c(raw: &str) -> Option<f64> {
    let milli: f64 = raw.trim().parse().ok()?;
    Some(milli / 1000.0)
}

/// /proc/net/dev 里挑第一个有流量的 WAN 候选口；NodeBabyLink 这类隧道口不在候选里。
fn parse_wan_counters(raw: &str) -> Option<(&'static str, u64, u64)> {
    for candidate in ["br-wan", "pppoe-wan", "eth5", "eth0"] {
        for line in raw.lines() {
            let Some((name, rest)) = line.split_once(':') else {
                continue;
            };
            if name.trim() != candidate {
                continue;
            }
            let cells: Vec<&str> = rest.split_whitespace().collect();
            if cells.len() < 9 {
                continue;
            }
            let rx = cells[0].parse::<u64>().unwrap_or(0);
            let tx = cells[8].parse::<u64>().unwrap_or(0);
            if rx + tx > 0 {
                return Some((candidate, rx, tx));
            }
        }
    }
    None
}

/// sniffer_flow_full 一行一条流；源/目的任一是 v6 字面量就记 v6。
fn parse_local_connection_counts(raw: &str) -> (u64, u64) {
    let (mut ipv4, mut ipv6) = (0u64, 0u64);
    for line in raw.lines() {
        let cells: Vec<&str> = line.split_whitespace().collect();
        if cells.len() < 3 {
            continue;
        }
        if cells[1].contains(':') || cells[2].contains(':') {
            ipv6 += 1;
        } else {
            ipv4 += 1;
        }
    }
    (ipv4, ipv6)
}

fn parse_local_ipv6_connection_count(raw: &str) -> Option<u64> {
    if raw.trim().is_empty() {
        return None;
    }
    Some(raw.lines().filter(|line| line.contains("ipv6")).count() as u64)
}

fn wan_rate_bps(current_bytes: u64, previous_bytes: u64, elapsed_seconds: u64) -> u64 {
    current_bytes
        .saturating_sub(previous_bytes)
        .saturating_mul(8)
        / elapsed_seconds.max(1)
}

fn local_telemetry_payload(config: &AgentConfig, state: &mut AgentState) -> Value {
    let now = now_epoch();
    let cpu = fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|raw| {
            let first = state.local_cpu_total == 0;
            let (percent, busy, total) =
                parse_local_cpu_percent(&raw, state.local_cpu_busy, state.local_cpu_total)?;
            state.local_cpu_busy = busy;
            state.local_cpu_total = total;
            (!first).then_some(percent)
        });
    let memory = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|raw| parse_local_memory_percent(&raw));
    let uptime = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|raw| parse_local_uptime_seconds(&raw));
    let temperature = fs::read_to_string("/sys/class/thermal/thermal_zone0/temp")
        .ok()
        .and_then(|raw| parse_local_temperature_c(&raw));
    let wan = fs::read_to_string("/proc/net/dev")
        .ok()
        .and_then(|raw| parse_wan_counters(&raw))
        .map(|(_, rx, tx)| {
            let dt = now.saturating_sub(state.local_rate_at);
            let mut value = json!({
                "totalDownloadBytes": rx,
                "totalUploadBytes": tx,
            });
            if state.local_rate_at != 0 && dt > 0 {
                value["downloadBps"] = json!(wan_rate_bps(rx, state.local_wan_rx, dt));
                value["uploadBps"] = json!(wan_rate_bps(tx, state.local_wan_tx, dt));
            }
            state.local_wan_rx = rx;
            state.local_wan_tx = tx;
            state.local_rate_at = now;
            value
        });
    let ipv6_conntrack = fs::read_to_string("/proc/net/nf_conntrack")
        .ok()
        .and_then(|raw| parse_local_ipv6_connection_count(&raw));
    let connections = fs::read_to_string("/proc/net/sniffer_flow_full")
        .ok()
        .map(|raw| {
            let (ipv4, ipv6) = parse_local_connection_counts(&raw);
            let ipv6 = ipv6_conntrack.unwrap_or(ipv6);
            if config.router_name.to_ascii_lowercase().contains("be50") {
                json!({ "ipv4": ipv4 })
            } else {
                json!({ "ipv4": ipv4, "ipv6": ipv6 })
            }
        });
    json!({
        "router": config.router_name,
        "telemetryAt": now,
        "telemetryEpoch": now,
        "telemetry": {
            "cpuPercent": cpu,
            "memoryPercent": memory,
            "storagePercent": state.storage_percent,
            "temperatureC": temperature,
            "uptimeSeconds": uptime,
            "onlineDeviceCount": state.devices.len(),
            "connections": connections,
            "wan": wan,
        }
    })
}

fn fast_wan_rate(row: &Value, upload: bool) -> f64 {
    let keys: &[&str] = if upload {
        &["tx_rate_bps", "tx_rate", "up", "uploadBps"]
    } else {
        &["rx_rate_bps", "rx_rate", "down", "downloadBps"]
    };
    keys.iter()
        .map(|key| number(row.get(*key)))
        .fold(0.0, f64::max)
}

fn fast_wan_total(row: &Value, upload: bool) -> f64 {
    let keys: &[&str] = if upload {
        &[
            "total_up",
            "total_upload",
            "totalTxBytes",
            "totalUploadBytes",
        ]
    } else {
        &[
            "total_down",
            "total_download",
            "totalRxBytes",
            "totalDownloadBytes",
        ]
    };
    keys.iter()
        .map(|key| number(row.get(*key)))
        .fold(0.0, f64::max)
}

fn fast_wan_rows(fast: &Value) -> Vec<Value> {
    let Some(raw) = object_path(fast, &["wan_stat", "wans"]) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    let mut push = |wan_id: &str, row: &Value| {
        if !row.is_object() || wan_id.is_empty() {
            return;
        }
        rows.push(json!({
            "wanId": wan_id,
            "uploadBps": fast_wan_rate(row, true) as u64,
            "downloadBps": fast_wan_rate(row, false) as u64,
            "totalUploadBytes": fast_wan_total(row, true) as u64,
            "totalDownloadBytes": fast_wan_total(row, false) as u64,
            "trafficSource": "fast_wan_stat",
        }));
    };
    match raw {
        Value::Object(values) => {
            for (wan_id, row) in values {
                if row.is_object()
                    && (wan_id == "wan" || wan_id == "wan1" || row.get("wanId").is_some())
                {
                    push(wan_id, row);
                }
            }
        }
        Value::Array(values) => {
            for row in values {
                let Some(wan_id) = row
                    .get("wanId")
                    .or_else(|| row.get("id"))
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                push(wan_id, row);
            }
        }
        _ => {}
    }
    rows
}

fn fast_wan_metrics(fast: &Value) -> (f64, f64, f64, f64) {
    let primary = object_path(fast, &["wan_stat", "wan"]).unwrap_or(&Value::Null);
    let aggregate = object_path(fast, &["wan_stat", "wans"]).unwrap_or(&Value::Null);
    let mut upload = fast_wan_rate(primary, true);
    let mut download = fast_wan_rate(primary, false);
    let mut total_upload = fast_wan_total(primary, true);
    let mut total_download = fast_wan_total(primary, false);
    if aggregate.is_object() {
        upload = upload.max(fast_wan_rate(aggregate, true));
        download = download.max(fast_wan_rate(aggregate, false));
        total_upload = total_upload.max(fast_wan_total(aggregate, true));
        total_download = total_download.max(fast_wan_total(aggregate, false));
    }
    if upload == 0.0 || download == 0.0 || total_upload == 0.0 || total_download == 0.0 {
        let rows = fast_wan_rows(fast);
        let row_upload: f64 = rows.iter().map(|row| fast_wan_rate(row, true)).sum();
        let row_download: f64 = rows.iter().map(|row| fast_wan_rate(row, false)).sum();
        let row_total_upload: f64 = rows.iter().map(|row| fast_wan_total(row, true)).sum();
        let row_total_download: f64 = rows.iter().map(|row| fast_wan_total(row, false)).sum();
        if upload == 0.0 {
            upload = row_upload;
        }
        if download == 0.0 {
            download = row_download;
        }
        if total_upload == 0.0 {
            total_upload = row_total_upload;
        }
        if total_download == 0.0 {
            total_download = row_total_download;
        }
    }
    (upload, download, total_upload, total_download)
}

fn telemetry_from_fast(
    fast: &Value,
    online_devices: usize,
    cached_storage_percent: Option<f64>,
) -> Value {
    let (upload_raw, download_raw, total_upload, total_download) = fast_wan_metrics(fast);
    let wan = object_path(fast, &["wan_stat", "wan"])
        .or_else(|| object_path(fast, &["wan_stat", "wans"]))
        .unwrap_or(&Value::Null);
    let wans = fast_wan_rows(fast);
    let mut telemetry = json!({
        "cpuPercent": number(fast.get("cpu_usage")).max(number(fast.get("cpuutil"))),
        "memoryPercent": number(fast.get("memutil")),
        "storagePercent": cached_storage_percent.unwrap_or_else(|| storage_percent_from_fast(fast)),
        "temperatureC": number(fast.get("temp")),
        "temperature2gC": number(fast.get("temp_2g")),
        "temperature5gC": number(fast.get("temp_5g")),
        "uptimeSeconds": number(fast.get("runtime")) as u64,
        "onlineDeviceCount": online_devices,
        "wan": {
            // eWeb ws_sysinfo 的 tx_rate_bps / tx_rate / up 已经是 bit/s，实测 BE72Pro
            // 的 up/down 与 total_up 字节增量 ×8 同量级。再乘 8 会让 agent 通道比
            // eWeb WS 通道高 8 倍，20 秒后数据源切换时速率会突然跳变。
            // local procfs 那条路径单独走 wan_rate_bps()，那里已经做了 bytes→bit 转换。
            "uploadRaw": upload_raw,
            "downloadRaw": download_raw,
            "uploadBps": upload_raw as u64,
            "downloadBps": download_raw as u64,
            "totalUploadBytes": total_upload as u64,
            "totalDownloadBytes": total_download as u64
        },
        "connections": {
            "ipv4": first_number_by_keys(
                wan,
                &[
                    "ipv4_connection_count",
                    "ipv4_session_count",
                    "ipv4_connections",
                    "ipv4_sessions",
                    "v4_connection_count",
                    "v4_session_count",
                    "connection_ipv4",
                    "session_ipv4"
                ],
            ) as u64,
            "ipv6": first_number_by_keys(
                wan,
                &[
                    "ipv6_connection_count",
                    "ipv6_session_count",
                    "ipv6_connections",
                    "ipv6_sessions",
                    "v6_connection_count",
                    "v6_session_count",
                    "connection_ipv6",
                    "session_ipv6"
                ],
            ) as u64,
            "flow": first_number_by_keys(wan, &["flow_cnt", "flow_count", "flows"]) as u64,
            "cps": first_number_by_keys(wan, &["cps", "connections_per_second"]) as u64
        }
    });
    if !wans.is_empty() {
        telemetry["wans"] = Value::Array(wans);
    }
    telemetry
}

fn csv_values(value: Option<&Value>) -> Value {
    let items = value
        .and_then(Value::as_str)
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| Value::String(item.to_string()))
        .collect::<Vec<_>>();
    Value::Array(items)
}

fn first_array_object<'a>(root: &'a Value, key: &str) -> Option<&'a Value> {
    root.get(key)?
        .as_array()?
        .iter()
        .find(|item| item.is_object())
}

fn meaningful(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(text) => !text.trim().is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
        _ => true,
    }
}

fn insert_meaningful(map: &mut Map<String, Value>, key: &str, value: Value) {
    if meaningful(&value) {
        map.insert(key.to_string(), value);
    }
}

fn value_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => String::new(),
    }
}

fn first_text_by_keys(root: &Value, keys: &[&str]) -> String {
    match root {
        Value::Object(map) => {
            for key in keys {
                if let Some(value) = map.get(*key) {
                    let text = value_text(Some(value));
                    if !text.is_empty() {
                        return text;
                    }
                }
            }
            for child in map.values() {
                let text = first_text_by_keys(child, keys);
                if !text.is_empty() {
                    return text;
                }
            }
            String::new()
        }
        Value::Array(items) => items
            .iter()
            .find_map(|child| {
                let text = first_text_by_keys(child, keys);
                if text.is_empty() {
                    None
                } else {
                    Some(text)
                }
            })
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn first_number_by_keys(root: &Value, keys: &[&str]) -> f64 {
    match root {
        Value::Object(map) => {
            for key in keys {
                if let Some(value) = map.get(*key) {
                    let parsed = number(Some(value));
                    if parsed > 0.0 || matches!(value, Value::Number(_) | Value::String(_)) {
                        return parsed;
                    }
                }
            }
            for child in map.values() {
                let parsed = first_number_by_keys(child, keys);
                if parsed > 0.0 {
                    return parsed;
                }
            }
            0.0
        }
        Value::Array(items) => items
            .iter()
            .map(|child| first_number_by_keys(child, keys))
            .find(|value| *value > 0.0)
            .unwrap_or(0.0),
        _ => 0.0,
    }
}

fn normalized_interface_name(value: &str) -> String {
    let lower = value.trim().to_ascii_lowercase();
    if lower == "wan" || lower == "wan0" {
        "WAN".into()
    } else if lower.starts_with("wan") {
        lower.to_ascii_uppercase()
    } else {
        value.trim().to_string()
    }
}

fn wan_interface_display(network: &Value) -> String {
    let mut names = Vec::<String>::new();
    if let Some(items) = network.get("wan").and_then(Value::as_array) {
        for item in items {
            let raw = value_text(
                item.get("name")
                    .or_else(|| item.get("intf_name"))
                    .or_else(|| item.get("ifname")),
            );
            let name = normalized_interface_name(&raw);
            if name.is_empty() {
                continue;
            }
            let status = value_text(
                item.get("enable")
                    .or_else(|| item.get("enabled"))
                    .or_else(|| item.get("status")),
            )
            .to_ascii_lowercase();
            let configured = name == "WAN"
                || matches!(status.as_str(), "1" | "true" | "on" | "up" | "connected")
                || !first_text_by_keys(item, &["username", "account", "ipaddr", "ip", "gateway"])
                    .is_empty();
            if configured && !names.contains(&name) {
                names.push(name);
            }
        }
    }
    if names.is_empty() {
        names.push("WAN".into());
    }
    names.join(" / ")
}

fn details_from_sources(
    slow: Option<&Value>,
    network: Option<&Value>,
    ipinfo: Option<&Value>,
    ap_list: Option<&Value>,
) -> Value {
    let mut details = Map::new();

    let ports = slow
        .and_then(|root| object_path(root, &["port_status", "List"]))
        .cloned()
        .or_else(|| network.and_then(|root| root.get("ports").cloned()));
    if let Some(value) = ports.as_ref().filter(|value| meaningful(value)) {
        details.insert("ports".into(), value.clone());
    }

    if let Some(wireless) = slow
        .and_then(|root| root.get("wireless"))
        .filter(|value| meaningful(value))
    {
        details.insert("wireless".into(), wireless.clone());
    }
    if let Some(network) = network {
        let clean = sanitize_config_value(network);
        if meaningful(&clean) {
            details.insert("network".into(), clean);
        }
    }

    let network_lan = network.and_then(|root| first_array_object(root, "lan"));
    let network_wan = network.and_then(|root| first_array_object(root, "wan"));
    let lan_ip_from_port = ports
        .as_ref()
        .and_then(Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .find(|item| item.get("name").and_then(Value::as_str) == Some("LAN"))
        })
        .and_then(|item| item.get("ipaddr"))
        .and_then(Value::as_str)
        .unwrap_or("");

    if network_lan.is_some() || !lan_ip_from_port.trim().is_empty() {
        let mut lan = Map::new();
        let lan_ip = network_lan
            .and_then(|item| item.get("ipaddr"))
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .unwrap_or(lan_ip_from_port);
        insert_meaningful(&mut lan, "ipv4", Value::String(lan_ip.to_string()));
        if let Some(item) = network_lan {
            let lan_mac = first_text_by_keys(item, &["mac", "macaddr", "macAddress", "hwaddr"]);
            insert_meaningful(&mut lan, "mac", Value::String(lan_mac));
            insert_meaningful(
                &mut lan,
                "netmask",
                item.get("netmask").cloned().unwrap_or(Value::Null),
            );
            insert_meaningful(
                &mut lan,
                "vlanId",
                item.get("vlanid")
                    .or_else(|| item.get("vlanId"))
                    .cloned()
                    .unwrap_or(Value::Null),
            );
            insert_meaningful(
                &mut lan,
                "dhcpLease",
                item.get("leasetime")
                    .or_else(|| item.get("leaseTime"))
                    .cloned()
                    .unwrap_or(Value::Null),
            );
        }
        if let Some(item) = network_wan {
            insert_meaningful(
                &mut lan,
                "uplink",
                item.get("name")
                    .or_else(|| item.get("intf_name"))
                    .cloned()
                    .unwrap_or(Value::Null),
            );
            let broadband_remark = first_text_by_keys(item, &["service", "serviceName"]);
            insert_meaningful(&mut lan, "broadbandRemark", Value::String(broadband_remark));
        }
        if !lan.is_empty() {
            details.insert("lan".into(), Value::Object(lan));
        }
    }

    let wan_info = ipinfo.and_then(|root| root.get("wan"));
    if wan_info.is_some() || slow.and_then(|root| root.get("wan_ip")).is_some() {
        let mut wan = Map::new();
        let wan_ipv4 = wan_info
            .and_then(|item| item.get("ip"))
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                slow.and_then(|root| root.get("wan_ip"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("");
        insert_meaningful(&mut wan, "ipv4", Value::String(wan_ipv4.to_string()));
        if let Some(item) = wan_info {
            insert_meaningful(
                &mut wan,
                "gateway",
                item.get("gateway").cloned().unwrap_or(Value::Null),
            );
            insert_meaningful(
                &mut wan,
                "netmask",
                item.get("mask").cloned().unwrap_or(Value::Null),
            );
            insert_meaningful(
                &mut wan,
                "proto",
                item.get("proto").cloned().unwrap_or(Value::Null),
            );
            insert_meaningful(
                &mut wan,
                "mtu",
                item.get("mtu").cloned().unwrap_or(Value::Null),
            );
            insert_meaningful(&mut wan, "dnsServers", csv_values(item.get("dnsList")));
        } else if let Some(item) = network_wan {
            insert_meaningful(
                &mut wan,
                "proto",
                item.get("proto").cloned().unwrap_or(Value::Null),
            );
            insert_meaningful(
                &mut wan,
                "mtu",
                item.get("mtu").cloned().unwrap_or(Value::Null),
            );
        }
        if let Some(network_root) = network {
            insert_meaningful(
                &mut wan,
                "interfaceDisplay",
                Value::String(wan_interface_display(network_root)),
            );
            let operator = first_text_by_keys(
                network_root,
                &[
                    "operator",
                    "isp",
                    "ispName",
                    "serviceName",
                    "carrier",
                    "provider",
                ],
            );
            insert_meaningful(&mut wan, "operator", Value::String(operator));
        }
        if let Some(status) = slow.and_then(|root| root.get("status")) {
            insert_meaningful(&mut wan, "status", status.clone());
        }
        if !wan.is_empty() {
            details.insert("wan".into(), Value::Object(wan));
        }
    }

    let ap = ap_list.and_then(|root| first_array_object(root, "list"));
    if let Some(item) = ap {
        let mut ap_out = Map::new();
        insert_meaningful(
            &mut ap_out,
            "networkName",
            item.get("networkName").cloned().unwrap_or(Value::Null),
        );
        insert_meaningful(
            &mut ap_out,
            "hostName",
            item.get("hostName").cloned().unwrap_or(Value::Null),
        );
        insert_meaningful(
            &mut ap_out,
            "model",
            item.get("devModel")
                .or_else(|| item.get("deviceType"))
                .cloned()
                .unwrap_or(Value::Null),
        );
        insert_meaningful(
            &mut ap_out,
            "managementIp",
            item.get("ip").cloned().unwrap_or(Value::Null),
        );
        insert_meaningful(
            &mut ap_out,
            "status",
            item.get("status").cloned().unwrap_or(Value::Null),
        );
        insert_meaningful(
            &mut ap_out,
            "workMode",
            item.get("forwardMode").cloned().unwrap_or(Value::Null),
        );
        insert_meaningful(
            &mut ap_out,
            "relayMode",
            item.get("relayMode").cloned().unwrap_or(Value::Null),
        );
        insert_meaningful(&mut ap_out, "bands", csv_values(item.get("band")));
        insert_meaningful(&mut ap_out, "channels", csv_values(item.get("channel")));
        insert_meaningful(
            &mut ap_out,
            "channelUtilization",
            csv_values(item.get("chutil")),
        );
        insert_meaningful(
            &mut ap_out,
            "stationCount",
            item.get("staNum").cloned().unwrap_or(Value::Null),
        );
        insert_meaningful(
            &mut ap_out,
            "software",
            item.get("software").cloned().unwrap_or(Value::Null),
        );
        insert_meaningful(
            &mut ap_out,
            "serialNumber",
            item.get("serialNumber").cloned().unwrap_or(Value::Null),
        );
        insert_meaningful(
            &mut ap_out,
            "mac",
            item.get("mac").cloned().unwrap_or(Value::Null),
        );
        if !ap_out.is_empty() {
            details.insert("ap".into(), Value::Object(ap_out));
        }
    }

    let ap_hostname = ap
        .and_then(|item| item.get("hostName"))
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            slow.and_then(|root| root.get("hostname"))
                .and_then(Value::as_str)
        });
    let ap_model = ap
        .and_then(|item| item.get("devModel").or_else(|| item.get("deviceType")))
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty());
    if ap_hostname.is_some() || ap_model.is_some() || slow.is_some() {
        let mut identity = Map::new();
        if let Some(hostname) = ap_hostname {
            insert_meaningful(
                &mut identity,
                "hostname",
                Value::String(hostname.to_string()),
            );
        }
        let model = ap_model.map(str::to_string).unwrap_or_else(router_model);
        insert_meaningful(&mut identity, "model", Value::String(model));
        if !identity.is_empty() {
            details.insert("identity".into(), Value::Object(identity));
        }
    }

    Value::Object(details)
}

async fn collect_dashboard_payload(
    config: &AgentConfig,
    state: &mut AgentState,
    force_details: bool,
    refresh_nonce: u64,
    include_telemetry: bool,
) -> Result<Value> {
    let now = now_epoch();
    let storage_due = state.last_storage_check_at == 0
        || now.saturating_sub(state.last_storage_check_at) >= 3_600;
    if storage_due {
        state.last_storage_check_at = now;
        match storage_percent_from_df() {
            Ok(value) => state.storage_percent = Some(value),
            Err(error) => log_limited(
                config,
                state,
                "WARN",
                "router-storage",
                &format!("router storage telemetry skipped: {:#}", error),
            ),
        }
    }

    let mut payload = json!({"router": config.router_name});
    if include_telemetry {
        let fast = match command_json("dev_sta", &["get", "-m", "ws_sysinfo", r#"{"get":"fast"}"#])
        {
            Ok(value) => value,
            Err(error) => {
                // Firmware without ws_sysinfo uses its local procfs sample.
                log_limited(
                    config,
                    state,
                    "WARN",
                    "router-fast-local",
                    &format!(
                        "eWeb fast unavailable, using local procfs telemetry: {:#}",
                        error
                    ),
                );
                return Ok(local_telemetry_payload(config, state));
            }
        };
        payload = json!({
            "router": config.router_name,
            "telemetryAt": now,
            "telemetryEpoch": now,
            "telemetry": telemetry_from_fast(&fast, state.devices.len(), state.storage_percent)
        });
    }
    // In daemon mode this timestamp schedules low-frequency dashboard metadata
    // checks only; actual telemetry belongs to the independent fast lane.
    state.last_dashboard_fast_at = now;

    let details_due = force_details
        || state.last_dashboard_details_at == 0
        || now.saturating_sub(state.last_dashboard_details_at)
            >= config.dashboard_details_interval_seconds.clamp(15, 300);
    let network_due = force_details
        || state.last_dashboard_network_at == 0
        || now.saturating_sub(state.last_dashboard_network_at)
            >= config.dashboard_network_interval_seconds.clamp(30, 600);

    let mut slow_value = None;
    let mut ipinfo_value = None;
    let mut ap_list_value = None;
    if details_due {
        match command_json("dev_sta", &["get", "-m", "ws_sysinfo", r#"{"get":"slow"}"#]) {
            Ok(value) => slow_value = Some(value),
            Err(error) => log_limited(
                config,
                state,
                "WARN",
                "router-slow",
                &format!("router slow telemetry skipped: {:#}", error),
            ),
        }
        match command_json("dev_sta", &["get", "-m", "ipinfo", "{}"]) {
            Ok(value) => ipinfo_value = Some(value),
            Err(error) => log_limited(
                config,
                state,
                "WARN",
                "router-ipinfo",
                &format!("router ipinfo skipped: {:#}", error),
            ),
        }
        match command_json("dev_sta", &["get", "-m", "ap_list", "{}"]) {
            Ok(value) => ap_list_value = Some(value),
            Err(error) => log_limited(
                config,
                state,
                "WARN",
                "router-ap-list",
                &format!("router ap_list skipped: {:#}", error),
            ),
        }
        if slow_value.is_some() || ipinfo_value.is_some() || ap_list_value.is_some() {
            state.last_dashboard_details_at = now;
        }
    }
    let mut network_value = None;
    if network_due {
        match command_json("dev_config", &["get", "-m", "network", "{}"]) {
            Ok(value) => {
                state.last_dashboard_network_at = now;
                network_value = Some(value);
            }
            Err(error) => log_limited(
                config,
                state,
                "WARN",
                "router-network",
                &format!("router network config skipped: {:#}", error),
            ),
        }
    }
    // WireGuard status is read-only and low-frequency (~30s). Detection is
    // intentionally independent: a failure only lands in wireguard.error and
    // never blocks the router dashboard push.
    let wireguard_due = state.last_wireguard_at == 0
        || now.saturating_sub(state.last_wireguard_at)
            >= config.wireguard_interval_seconds.clamp(15, 600);
    if wireguard_due {
        // A firewall reload rebuilds the zone ipsets from netifd and drops labwg0 again,
        // so the binding has to be re-asserted on the same low-frequency cadence.
        crate::wireguard::ensure_wg_zone_iface_bound(&crate::wireguard::default_interface_name());
        let detected = crate::wireguard::detect_wireguard();
        state.wireguard_status = serde_json::to_value(detected).ok();
        state.last_wireguard_at = now;
    }
    payload["wireguard"] = state.wireguard_status.clone().unwrap_or(Value::Null);
    if slow_value.is_some()
        || network_value.is_some()
        || ipinfo_value.is_some()
        || ap_list_value.is_some()
    {
        payload["details"] = details_from_sources(
            slow_value.as_ref(),
            network_value.as_ref(),
            ipinfo_value.as_ref(),
            ap_list_value.as_ref(),
        );
        payload["detailsAt"] = json!(now);
        payload["detailsEpoch"] = json!(now);
    }
    if refresh_nonce > 0 {
        payload["refreshNonce"] = json!(refresh_nonce);
    }
    let ddns_due = state.last_ddns_address_at == 0
        || now.saturating_sub(state.last_ddns_address_at) >= 30
        || force_details;
    if ddns_due {
        state.ddns_address = serde_json::to_value(ddns_address::detect().await).ok();
        state.last_ddns_address_at = now;
    }
    payload["ddnsAddress"] = state.ddns_address.clone().unwrap_or(Value::Null);
    Ok(payload)
}

fn router_credentials_from_network(network: &Value, refresh_nonce: u64) -> Value {
    let lan_scope = network.get("lan").unwrap_or(network);
    let lan_mac = first_text_by_keys(lan_scope, &["mac", "macaddr", "macAddress", "hwaddr"]);
    let mut wans = Vec::new();
    if let Some(sections) = network.as_object() {
        for (wan_id, scope) in sections {
            let normalized = wan_id.trim().to_ascii_lowercase();
            if normalized != "wan" && !normalized.starts_with("wan") {
                continue;
            }
            let username = first_text_by_keys(
                scope,
                &[
                    "username",
                    "userName",
                    "user_name",
                    "account",
                    "pppoeUser",
                    "pppoe_username",
                    "pppoe_account",
                    "broadbandAccount",
                    "user",
                ],
            );
            let password = first_text_by_keys(
                scope,
                &[
                    "password",
                    "passwd",
                    "pwd",
                    "pppoePassword",
                    "pppoe_password",
                    "pppoe_passwd",
                    "broadbandPassword",
                ],
            );
            if username.is_empty() && password.is_empty() {
                continue;
            }
            wans.push(json!({
                "wanId": normalized,
                "username": username,
                "password": password,
                "passwordConfigured": !password.is_empty(),
            }));
        }
    }
    let default = wans
        .iter()
        .find(|row| row.get("wanId").and_then(Value::as_str) == Some("wan"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    json!({
        "router": "",
        "lanMac": lan_mac,
        "username": default.get("username").cloned().unwrap_or(Value::String(String::new())),
        "password": default.get("password").cloned().unwrap_or(Value::String(String::new())),
        "passwordConfigured": default.get("passwordConfigured").cloned().unwrap_or(Value::Null),
        "wans": wans,
        "refreshNonce": refresh_nonce,
    })
}

fn collect_router_credentials(config: &AgentConfig, refresh_nonce: u64) -> Result<Value> {
    let network = command_json("dev_config", &["get", "-m", "network", "{}"])?;
    let mut payload = router_credentials_from_network(&network, refresh_nonce);
    payload["router"] = json!(config.router_name);
    Ok(payload)
}

async fn sync_router_credentials(
    client: &Client,
    config: &AgentConfig,
    state: &mut AgentState,
    refresh_nonce: u64,
) -> Result<()> {
    let payload = collect_router_credentials(config, refresh_nonce)?;
    post_json(
        client,
        config,
        "/api/router/dashboard/credentials/push",
        &payload,
    )
    .await?;
    state.last_credentials_refresh_nonce = refresh_nonce;
    Ok(())
}

async fn sync_router_dashboard(
    client: &Client,
    config: &AgentConfig,
    state: &mut AgentState,
    force: bool,
) -> Result<()> {
    let payload = collect_dashboard_payload(
        config,
        state,
        force,
        if force {
            state.last_dashboard_refresh_nonce
        } else {
            0
        },
        force,
    )
    .await?;
    let response = post_json_once(client, config, "/api/router/dashboard/push", &payload).await?;
    let requested = response
        .get("refreshNonce")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if requested > state.last_dashboard_refresh_nonce {
        let full = collect_dashboard_payload(config, state, true, requested, force).await?;
        post_json_once(client, config, "/api/router/dashboard/push", &full).await?;
        state.last_dashboard_refresh_nonce = requested;
    }
    let credentials_requested = response
        .get("credentialsRefreshNonce")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if credentials_requested > state.last_credentials_refresh_nonce {
        sync_router_credentials(client, config, state, credentials_requested).await?;
    }
    Ok(())
}

async fn collect_user_list() -> Result<Value> {
    let raw = command_output(
        "dev_sta",
        &[
            "get",
            "-m",
            "user_list",
            r#"{"devType":"all","dataType":"timely"}"#,
        ],
    )?;
    if raw.trim().is_empty() {
        bail!("dev_sta returned an empty user_list");
    }
    let value = parse_command_json("dev_sta", &raw)?;
    let value = match value {
        Value::Object(ref root) if !root.contains_key("list") && root.get("data").is_some() => root.get("data").cloned().unwrap_or(Value::Null),
        other => other,
    };
    let mut root = match value {
        Value::Object(root) => root,
        Value::Array(list) => Map::from_iter([("list".to_string(), Value::Array(list))]),
        other => bail!("dev_sta returned unsupported user_list payload: {}", other),
    };
    let mut devices = BTreeMap::new();
    find_devices(&Value::Object(root.clone()), &mut devices);
    let has_presence_state = |device: &Value| {
        ["onlineState", "online_state", "presenceState", "onlineStatus", "status", "state"]
            .iter().any(|key| device.get(*key).map(|value| {
                !value.is_null() && value.as_str().map(|text| !text.trim().is_empty()).unwrap_or(true)
            }).unwrap_or(false))
    };
    let has_new_terminal_schema = devices.values().any(|device| {
        has_presence_state(device)
            && ["ipv6List", "addresses", "devModel", "onlineDuration", "offlinetime", "switchPort", "port"]
                .iter().any(|key| device.get(*key).map(|value| !value.is_null()).unwrap_or(false))
    });
    let mut collection = if has_new_terminal_schema {
        collect_terminal_evidence().await
    } else {
        json!({"coverage":"legacy","observedAt":now_epoch(),"sources":{
            "userList":"ok","wireless":"skipped","fdb":"skipped","dhcp":"skipped","neighbors":"skipped","events":"skipped"
        },"evidence":{}})
    };
    if let Some(collection) = collection.as_object_mut() {
        collection.insert("strictFirmwarePresence".into(), json!(has_new_terminal_schema));
    }
    root.insert("terminalCollection".into(), collection);
    Ok(Value::Object(root))
}

async fn bounded_local_text(program: &str, args: &[&str]) -> Option<String> {
    let args = args.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let output = tokio::process::Command::new(program)
        .args(args)
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(Duration::from_millis(750), output).await.ok()?.ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).to_string())
}

fn wireless_interfaces() -> Vec<String> {
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else { return Vec::new() };
    entries.filter_map(Result::ok).filter_map(|entry| {
        let wireless = entry.path().join("phy80211");
        wireless.exists().then(|| entry.file_name().to_string_lossy().to_string())
    }).collect()
}

fn evidence_mac(value: &str) -> Option<String> {
    let mac = normalize_mac(value);
    (mac.len() == 17 && mac.as_bytes().iter().skip(2).step_by(3).all(|b| *b == b':')).then_some(mac)
}

/// Capability-driven, read-only evidence. Commands share the existing inventory
/// cadence and have a 750 ms deadline; no ping, probe or active scan is issued.
async fn collect_terminal_evidence() -> Value {
    let wireless = async {
        let mut success = true;
        let mut rows = Vec::new();
        let collect = async {
            for interface in wireless_interfaces() {
                let Some(text) = bounded_local_text("iw", &["dev", &interface, "station", "dump"]).await else { success = false; continue };
            let mut current_mac = String::new();
            for line in text.lines() {
                let line = line.trim();
                if let Some(mac) = line.strip_prefix("Station ").and_then(|s| s.split_whitespace().next()) {
                    current_mac = evidence_mac(mac).unwrap_or_default();
                    rows.push(json!({"mac":current_mac,"dev":interface,"associated":true}));
                } else if !current_mac.is_empty() {
                    if let Some(signal) = line.strip_prefix("signal: ") {
                        if let Some(row) = rows.last_mut() { row["rssi"] = json!(signal); }
                    }
                    if let Some(rate) = line.strip_prefix("tx bitrate: ") {
                        if let Some(row) = rows.last_mut() { row["rxrate"] = json!(rate); }
                    }
                }
            }
            }
        };
        if tokio::time::timeout(Duration::from_millis(1500), collect).await.is_err() {
            success = false;
        }
        (rows, success)
    };
    let fdb = async {
        let Some(text) = bounded_local_text("ip", &["bridge", "fdb", "show"]).await else { return (Vec::new(), false) };
        let rows = text.lines().filter_map(|line| {
            let parts = line.split_whitespace().collect::<Vec<_>>();
            let mac = evidence_mac(parts.first()?)?;
            if parts.iter().any(|x| matches!(*x, "offload" | "self" | "local" | "static" | "permanent")) { return None; }
            let dev = parts.windows(2).find(|x| x[0] == "dev").map(|x| x[1]).unwrap_or("");
            Some(json!({"mac":mac,"dev":dev,"state":"DYNAMIC"}))
        }).collect::<Vec<_>>();
        (rows, true)
    };
    let neighbors = async {
        let Some(text) = bounded_local_text("ip", &["neigh", "show"]).await else { return (Vec::new(), false) };
        let rows = text.lines().filter_map(|line| {
            let parts = line.split_whitespace().collect::<Vec<_>>();
            let mac = evidence_mac(parts.windows(2).find(|x| x[0] == "lladdr")?.get(1)?)?;
            let state = parts.last().copied().unwrap_or("");
            if matches!(state.to_ascii_uppercase().as_str(), "FAILED" | "INCOMPLETE" | "NOARP" | "PERMANENT") { return None; }
            let dev = parts.windows(2).find(|x| x[0] == "dev").map(|x| x[1]).unwrap_or("");
            Some(json!({"mac":mac,"ip":parts.first()?,"dev":dev,"state":state}))
        }).collect::<Vec<_>>();
        (rows, true)
    };
    let leases = std::fs::read_to_string(crate::minute_stats::DHCP_LEASES).unwrap_or_default();
    let dhcp_ok = !leases.is_empty();
    let dhcp = leases.lines().filter_map(|line| {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        Some(json!({"mac":evidence_mac(*fields.get(1)?)?,"ip":*fields.get(2)?,"source":"dhcp_lease"}))
    }).collect::<Vec<_>>();
    let events = async {
        let Some(text) = bounded_local_text("logread", &["-l", "80"]).await else { return (Vec::new(), false) };
        let rows = text.lines().filter_map(|line| {
            let lower = line.to_ascii_lowercase();
            let epoch = line.split_whitespace().next().and_then(|value| value.parse::<u64>().ok());
            let fresh = epoch.map(|value| now_epoch().saturating_sub(value) <= 120).unwrap_or(false);
            if !fresh { return None; }
            let mac = evidence_mac(line.split(|c: char| !(c.is_ascii_hexdigit() || c == ':' || c == '-')).find(|s| s.len() >= 12)?)?;
            let state = if lower.contains("offline") || lower.contains("disconnected") || lower.contains("deauth") { "offline" }
                else if lower.contains("online") || lower.contains("connected") || lower.contains("associated") { "online" } else { return None };
            Some(json!({"mac":mac,"state":state,"fresh":true,"epoch":epoch,"message":line}))
        }).collect::<Vec<_>>();
        (rows, true)
    };
    let ((wireless, wireless_ok), (fdb, fdb_ok), (neighbors, neighbors_ok), (events, events_ok)) = tokio::join!(wireless, fdb, neighbors, events);
    let sources = json!({
        "wirelessStations": wireless, "fdb": fdb, "dhcp": dhcp,
        "neighbors": neighbors, "events": events,
    });
    let successful = [wireless_ok, fdb_ok, neighbors_ok, events_ok].iter().filter(|ok| **ok).count();
    let coverage = if successful == 0 { "failed" } else if successful == 4 && dhcp_ok { "complete" } else { "partial" };
    json!({"coverage":coverage,"observedAt":now_epoch(),"sources":{
        "userList":"ok","wireless":if wireless_ok{"ok"}else{"unavailable"},"fdb":if fdb_ok{"ok"}else{"unavailable"},
        "dhcp":if dhcp_ok{"ok"}else{"unavailable"},"neighbors":if neighbors_ok{"ok"}else{"unavailable"},"events":if events_ok{"ok"}else{"unavailable"}
    },"evidence":sources})
}

fn normalize_mac(value: &str) -> String {
    let raw = value.trim().replace('-', ":").to_ascii_lowercase();
    if raw.contains(':') || raw.len() != 12 {
        return raw;
    }
    (0..6)
        .map(|i| &raw[i * 2..i * 2 + 2])
        .collect::<Vec<_>>()
        .join(":")
}

fn device_mac(object: &Map<String, Value>) -> Option<String> {
    ["mac", "devMac", "macAddr", "staMac", "deviceMac"]
        .iter()
        .find_map(|key| object.get(*key).and_then(Value::as_str))
        .map(normalize_mac)
        .filter(|x| !x.is_empty())
}

fn find_devices(value: &Value, output: &mut BTreeMap<String, Value>) {
    match value {
        Value::Object(object) => {
            if let Some(mac) = device_mac(object) {
                output.insert(mac, value.clone());
            }
            for child in object.values() {
                find_devices(child, output);
            }
        }
        Value::Array(items) => {
            for child in items {
                find_devices(child, output);
            }
        }
        _ => {}
    }
}

fn router_snapshot(config: &AgentConfig) -> Value {
    let route = command_output("ip", &["-6", "route", "show", "default"]).unwrap_or_default();
    let default_if = route
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .find(|x| x[0] == "dev")
        .map(|x| x[1].to_string())
        .unwrap_or_default();
    let address_text = if default_if.is_empty() {
        String::new()
    } else {
        command_output(
            "ip",
            &["-6", "addr", "show", "dev", &default_if, "scope", "global"],
        )
        .unwrap_or_default()
    };
    let addresses: Vec<Value> = address_text
        .lines()
        .filter_map(|line| {
            let text = line.trim();
            if !text.starts_with("inet6 ") {
                return None;
            }
            let ip = text
                .split_whitespace()
                .nth(1)?
                .split('/')
                .next()?
                .to_string();
            Some(json!({"ip": ip, "name": "WAN IPv6", "primary": true, "source": "rust_agent"}))
        })
        .collect();
    let neighbors_text = command_output("ip", &["-6", "neigh", "show"]).unwrap_or_default();
    let neighbors: Vec<Value> = neighbors_text.lines().filter_map(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let ip = parts.first()?.to_string();
        let mac = parts.windows(2).find(|x| x[0] == "lladdr").map(|x| x[1])?;
        let dev = parts.windows(2).find(|x| x[0] == "dev").map(|x| x[1]).unwrap_or("");
        Some(json!({"ip": ip, "mac": normalize_mac(mac), "dev": dev, "state": parts.last().unwrap_or(&""), "source": "rust_agent"}))
    }).collect();
    json!({"type":"snapshot","ts":now_epoch(),"router":config.router_name,"ipv6_mode":if addresses.is_empty(){"unknown"}else{"native"},
        "ipv6_default_if":default_if,"router_wan6":addresses.first().and_then(|x|x.get("ip")).and_then(Value::as_str).unwrap_or(""),
        "wan_ipv6_list":addresses,"ipv6_neighbors":neighbors})
}

fn event_payload(event: &str, mac: &str, device: &Value) -> Value {
    let mut body = device.as_object().cloned().unwrap_or_default();
    body.insert("type".into(), json!("device_event"));
    body.insert("event".into(), json!(event));
    body.insert("ts".into(), json!(now_epoch()));
    body.insert("mac".into(), json!(mac));
    body.insert("device".into(), device.clone());
    Value::Object(body)
}

fn queue_device_events(state: &mut AgentState, user_list: &Value) {
    let mut observed = BTreeMap::new();
    let list_scope = user_list.get("list").or_else(|| user_list.get("user_list")).or_else(|| user_list.get("userList")).unwrap_or(user_list);
    find_devices(list_scope, &mut observed);
    let collection = user_list.get("terminalCollection").unwrap_or(&Value::Null);
    let evidence = collection.get("evidence").unwrap_or(&Value::Null);
    let strict_firmware_presence = collection.get("strictFirmwarePresence").and_then(Value::as_bool).unwrap_or(false);
    let wireless = evidence.get("wirelessStations").and_then(Value::as_array).cloned().unwrap_or_default();
    let fdb = evidence.get("fdb").and_then(Value::as_array).cloned().unwrap_or_default();
    let neighbors = evidence.get("neighbors").and_then(Value::as_array).cloned().unwrap_or_default();
    let events = evidence.get("events").and_then(Value::as_array).cloned().unwrap_or_default();
    let has_evidence = |rows: &[Value], mac: &str| rows.iter().any(|row| row.as_object().and_then(device_mac).as_deref() == Some(mac));
    let sources = collection.get("sources").unwrap_or(&Value::Null);
    let supplemental_available = !wireless.is_empty() || !fdb.is_empty() || !neighbors.is_empty()
        || ["wireless", "fdb", "neighbors"].iter().any(|name| {
            sources.get(*name).and_then(Value::as_str) == Some("ok")
        });
    let previous = std::mem::take(&mut state.devices);
    let previous_unknown = state.unknown_devices.clone();
    let mut unknown = std::mem::take(&mut state.unknown_devices);
    let mut new = BTreeMap::new();
    let mut confirmed_offline = BTreeMap::new();
    for (mac, device) in observed {
        let state_value = ["onlineState", "online_state", "presenceState", "onlineStatus", "status", "state"].iter()
            .find_map(|key| device.get(*key));
        let state_name = match state_value {
            Some(Value::String(value)) => match value.trim() {
                "1" => "ONLINE".into(),
                "2" => "ONLINE_UNCONFIRM".into(),
                "3" | "4" => "OFFLINE".into(),
                "0" => "UNKNOWN".into(),
                _ => value.trim().to_ascii_uppercase().replace('-', "_").replace(' ', "_"),
            },
            Some(Value::Bool(value)) => if *value { "ONLINE".into() } else { "OFFLINE".into() },
            Some(Value::Number(value)) => match value.as_i64().unwrap_or(-1) {
                1 => "ONLINE".into(),
                2 => "ONLINE_UNCONFIRM".into(),
                3 | 4 => "OFFLINE".into(),
                0 => "UNKNOWN".into(),
                _ => String::new(),
            },
            _ => String::new(),
        };
        let explicit_state = matches!(state_name.as_str(),
            "ONLINE" | "CONNECTED" | "ASSOCIATED" | "UP" | "REACHABLE" | "ACTIVE" |
            "OFFLINE" | "DISCONNECTED" | "DOWN" | "LEFT" | "INACTIVE" |
            "ONLINE_UNCONFIRM" | "ONLINE_UNCONFIRMED" | "UNCONFIRMED" | "UNKNOWN" | "SLEEPING" | "SLEEP" | "0" | "2" |
            "1" | "3" | "4" | "DELETE" | "DELETED"
        );
        let online_field = device.get("online").and_then(|value| match value {
            Value::Bool(flag) => Some(*flag),
            Value::Number(number) => number.as_i64().map(|number| number != 0),
            Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" | "online" | "connected" => Some(true),
                "0" | "false" | "no" | "off" | "offline" | "disconnected" => Some(false),
                _ => None,
            },
            _ => None,
        });
        let firmware_offline = matches!(state_name.as_str(), "OFFLINE" | "DISCONNECTED" | "DOWN" | "LEFT" | "INACTIVE")
            || (!explicit_state && online_field == Some(false));
        let firmware_online = matches!(state_name.as_str(), "ONLINE" | "CONNECTED" | "ASSOCIATED" | "UP" | "REACHABLE" | "ACTIVE")
            || (!explicit_state && online_field == Some(true));
        let unconfirmed = matches!(state_name.as_str(), "ONLINE_UNCONFIRM" | "ONLINE_UNCONFIRMED" | "UNCONFIRMED" | "UNKNOWN" | "SLEEPING" | "SLEEP" | "0" | "2");
        let neighbor_reachable = neighbors.iter().any(|row| {
            row.as_object().and_then(device_mac).as_deref() == Some(mac.as_str())
                && row.get("state").and_then(Value::as_str).map(|value| value.eq_ignore_ascii_case("REACHABLE")).unwrap_or(false)
        });
        let strong_positive = has_evidence(&wireless, &mac) || has_evidence(&fdb, &mac) || neighbor_reachable;
        let offline = firmware_offline && !strong_positive;
        // A returned user_list row keeps the legacy online meaning on old and
        // official firmware even when local evidence commands are unavailable.
        // A failed user_list is passed in as an empty snapshot by agent_cycle.
        let legacy_online = !explicit_state && online_field.is_none();
        let online = strong_positive || (!offline && !unconfirmed && (
            legacy_online || (firmware_online && (!strict_firmware_presence || !supplemental_available))
        ));
        if offline {
            confirmed_offline.insert(mac.clone(), device);
            unknown.remove(&mac);
        } else if online {
            new.insert(mac.clone(), device);
            unknown.remove(&mac);
        } else {
            let mut pending = device;
            pending["onlineState"] = json!("unknown");
            pending["presenceUnknown"] = json!(true);
            unknown.insert(mac, pending);
        }
    }
    for (mac, device) in previous.clone() {
        if new.contains_key(&mac) || confirmed_offline.contains_key(&mac) {
            continue;
        }
        let mut pending = device;
        pending["onlineState"] = json!("unknown");
        pending["presenceUnknown"] = json!(true);
        unknown.entry(mac).or_insert(pending);
    }
    let online_events = new.iter()
        .filter(|(mac, _)| !previous.contains_key(*mac) && !previous_unknown.contains_key(*mac))
        .map(|(mac, device)| event_payload("online", mac, device)).collect::<Vec<_>>();
    // A missing association never generates offline. Only an explicit firmware
    // offline enum is allowed to close the previous confirmed-online session.
    let mut offline_events = confirmed_offline.iter()
        .filter(|(mac, _)| previous.contains_key(*mac) && !previous_unknown.contains_key(*mac))
        .map(|(mac, device)| event_payload("offline", mac, device)).collect::<Vec<_>>();
    offline_events.extend(events.iter().filter(|event| event.get("state").and_then(Value::as_str) == Some("offline"))
        .filter_map(|event| {
            let mac = event.as_object().and_then(device_mac)?;
            if previous_unknown.contains_key(&mac) { return None; }
            previous.get(&mac).map(|device| event_payload("offline", &mac, device))
        }));
    state.pending_events.extend(online_events);
    state.pending_events.extend(offline_events);
    state.devices = new;
    state.unknown_devices = unknown;
}

async fn flush_device_events(client: &Client, config: &AgentConfig, state: &mut AgentState) {
    let pending = std::mem::take(&mut state.pending_events);
    let mut retry = Vec::new();
    for body in pending {
        if let Err(error) = post_json_once(client, config, "/api/router/push", &body).await {
            let event = body
                .get("event")
                .and_then(Value::as_str)
                .unwrap_or("device");
            let mac = body.get("mac").and_then(Value::as_str).unwrap_or("");
            log_limited(
                config,
                state,
                "WARN",
                "event-retry",
                &format!(
                    "{} event queued for retry mac={} error={:#}",
                    event, mac, error
                ),
            );
            retry.push(body);
        }
    }
    state.pending_events = retry;
}

fn url_encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{:02X}", b),
        })
        .collect()
}

async fn sync_child_guard(client: &Client, config: &AgentConfig) -> Result<()> {
    let router = url_encode(&config.router_name);
    let root = get_json(
        client,
        config,
        &format!("/api/router/child-guard/commands?router={}&limit=1", router),
    )
    .await?;
    let commands = root
        .get("commands")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if commands.is_empty() {
        return Ok(());
    }
    for command in commands {
        let id = command
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let action = command
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let payload = command.get("payload").cloned().unwrap_or_else(|| json!({}));
        let result = tokio::task::spawn_blocking(move || {
            crate::child_guard::execute(&action, &payload)
        })
        .await
        .unwrap_or_else(
            |error| json!({"ok": false, "errorCode": "adapter_panic", "error": error.to_string()}),
        );
        // Return each result before taking another command. A slow report must
        // not hide an already-completed manual change behind a batch response.
        post_json(client, config, &format!("/api/router/child-guard/ack?router={}", router),
            &json!({"acks": [{"id": id,
                "ok": result.get("ok").and_then(Value::as_bool).unwrap_or(false), "result": result}]})).await?;
    }
    Ok(())
}

/// 特征库出站同步的尝试间隔。文件指纹没变时这一轮连 HTTP 都不发，所以 5 分钟
/// 一次足够，又能让「一键增强」之后的新库很快被 Hub 看到。
const RDPI_SYNC_INTERVAL_SECS: u64 = 300;
static RDPI_LAST_ATTEMPT_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 把路由器上的 RDPI 库推给 Hub，替代 Hub 反向 SSH 进来读。
///
/// 读文件要 fork 不了但也可能读到半截，丢进 `spawn_blocking`；只有 Hub 收下了才
/// 记指纹，失败下一轮自己重推。
async fn sync_rdpi(client: &Client, config: &AgentConfig) -> Result<()> {
    let now = now_epoch();
    let last = RDPI_LAST_ATTEMPT_AT.load(std::sync::atomic::Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < RDPI_SYNC_INTERVAL_SECS {
        return Ok(());
    }
    RDPI_LAST_ATTEMPT_AT.store(now, std::sync::atomic::Ordering::Relaxed);

    let snapshot = tokio::task::spawn_blocking(move || crate::rdpi::changed_snapshot(now))
        .await
        .map_err(|error| anyhow::anyhow!("rdpi read task panicked: {error}"))??;
    let snapshot = match snapshot {
        Some(value) => value,
        // 文件没变，什么都不用发。
        None => return Ok(()),
    };
    let apps = snapshot
        .get("apps")
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));
    let mark = snapshot
        .get("fingerprint")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let count = apps.as_array().map(Vec::len).unwrap_or(0);
    let body = serde_json::json!({
        "router": config.router_name,
        "apps": apps,
        "dbText": snapshot.get("dbText").cloned().unwrap_or(Value::Null),
        "readAtEpoch": snapshot.get("readAtEpoch").cloned().unwrap_or(Value::from(now)),
        "fingerprint": mark,
    });
    post_json(client, config, "/api/router/rdpi/ingest", &body).await?;
    crate::rdpi::note_pushed(mark, now);
    log_line(config, "INFO", &format!("rdpi db pushed: {count} apps"));
    Ok(())
}

/// Hub 下发的特征库写入。和读一样走出站通道，Hub 不再反向 SSH 进路由器。
async fn sync_rdpi_commands(
    client: &Client,
    config: &AgentConfig,
    state: &mut AgentState,
) -> Result<()> {
    let router = url_encode(&config.router_name);
    let root = get_json(
        client,
        config,
        &format!("/api/router/rdpi/commands?router={}&limit=5", router),
    )
    .await?;
    let commands = root
        .get("commands")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if commands.is_empty() {
        return Ok(());
    }
    let mut acknowledgements = Vec::new();
    for command in commands {
        let id = command
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let action = command
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let payload = command.get("payload").cloned().unwrap_or_else(|| json!({}));
        let action_for_worker = action.clone();
        let result = tokio::task::spawn_blocking(move || {
            crate::rdpi::execute(&action_for_worker, &payload)
        })
        .await
        .unwrap_or_else(
            |error| json!({"ok": false, "errorCode": "adapter_panic", "error": error.to_string()}),
        );
        let text = redact(&result.to_string(), &config.hook_token);
        log_line(config, "INFO", &format!("rdpi command {action}: {text}"));
        acknowledgements.push(json!({
            "id": id,
            "ok": result.get("ok").and_then(Value::as_bool).unwrap_or(false),
            "result": result,
        }));
    }
    post_json(
        client,
        config,
        &format!("/api/router/rdpi/ack?router={}", router),
        &json!({"acks": acknowledgements}),
    )
    .await?;
    state.last_command_at = now_epoch();
    Ok(())
}

/// Keep the natural-minute buckets warm and hand the deltas to the Hub.
///
/// Sampling is a background duty on its own 5s cadence — it does not care
/// whether anyone is looking at the App, and a page open must never start a
/// scan. The App reads whatever the last push left in the Hub, so this is the
/// only place in the relay that touches the firmware tables.
///
/// The store and the cadence both live for the whole process (see
/// `minute_stats::with_store`), so a `get_usage_stats` command can read the
/// aggregates without discarding the per-flow baselines the next sample needs.
async fn sync_usage_stats(client: &Client, config: &AgentConfig) -> Result<()> {
    let now = now_epoch();
    let mut problems: Vec<String> = Vec::new();

    // The firmware forgets its identify list and full mode every time the guard
    // configuration is reloaded, and with either one off the flow table holds no
    // classified row at all — so this is a slow-cycle re-assertion, not setup.
    if minute_stats::sniffer_due(now) {
        minute_stats::note_sniffer(now);
        match tokio::task::spawn_blocking(minute_stats::prepare_sniffer).await {
            Ok(true) => {}
            Ok(false) => {
                // 重申失败就是 sniffer 不可用。真机抓到过进程干脆没了、而 procd 因为
                // `respawn retry: 5` 的预算耗尽不再拉起的现场，应用时长因此冻结了近
                // 一小时没人管 —— 所以这里主动重启一次，下一轮重申再确认。
                // 没有受守护设备时 prepare_sniffer 也返回 false，那是「没东西可声明」，
                // 不能拿它当重启的理由。两者都要 fork，所以丢进 spawn_blocking，
                // 不把异步执行线程占住。
                // 重启 sniffer 不再以「有守护设备」为前提。那个条件本来是防止误清守护用户，
                // 但名单为空时重启本来就是免费的，而短路它会让用量永远停在原地只留一句 WARN。
                let restarted =
                    tokio::task::spawn_blocking(move || minute_stats::restart_sniffer(now))
                        .await
                        .unwrap_or(false);
                if restarted {
                    if minute_stats::has_guarded_devices() {
                        // 重启会清掉已经推进 sniffer 的守护用户，让 child_guard 再推一次。
                        crate::child_guard::trigger_reload();
                    }
                    problems.push(
                        "sniffer identification unavailable; restarted sniffer.elf".to_string(),
                    );
                } else {
                    problems.push(
                        "sniffer identification unavailable; restart rate-limited or failed"
                            .to_string(),
                    );
                }
            }
            Err(error) => problems.push(format!("sniffer preparation failed: {}", error)),
        }
    }

    if minute_stats::sample_due(now) {
        match tokio::task::spawn_blocking(move || minute_stats::sample_now(now)).await {
            Ok(Ok(report)) => {
                // One line a minute is what makes "the numbers froze" debuggable
                // from the router alone: it separates an empty firmware table
                // from buckets that stopped advancing.
                if minute_stats::log_due(now) {
                    log_line(
                        &config,
                        "INFO",
                        &format!("usage sample: {}", report.summary()),
                    );
                }
            }
            Ok(Err(problem)) => problems.push(problem),
            Err(error) => problems.push(format!("usage sample task failed: {}", error)),
        }
    }

    // Minutes are only settled once their natural minute has passed, so a 30s
    // push is what keeps "今日上网" from lagging more than a minute behind.
    if minute_stats::push_due(now) {
        match tokio::task::spawn_blocking(minute_stats::unsent_payload).await {
            Ok(None) => minute_stats::note_push(now),
            Ok(Some(body)) => {
                match post_json(
                    client,
                    config,
                    "/api/router/child-guard/usage/ingest",
                    &body,
                )
                .await
                {
                    Ok(_) => {
                        minute_stats::note_payload_pushed(&body);
                        minute_stats::note_push(now);
                    }
                    // Watermarks stay put, so the next cycle re-sends the same
                    // minutes and the Hub's idempotent insert absorbs it.
                    Err(error) => problems.push(format!("usage ingest push failed: {:#}", error)),
                }
            }
            Err(error) => problems.push(format!("usage payload task failed: {}", error)),
        }
    }

    if problems.is_empty() {
        Ok(())
    } else {
        Err(anyhow!(problems.join(" | ")))
    }
}

async fn sync_portmaps(
    client: &Client,
    config: &AgentConfig,
    state: &mut AgentState,
) -> Result<()> {
    let router = url_encode(&config.router_name);
    let root = get_json(
        client,
        config,
        &format!("/api/router/portmaps/commands?router={}&limit=20", router),
    )
    .await?;
    let local_epoch = now_epoch();
    let server_epoch = root
        .get("serverEpoch")
        .or_else(|| root.get("serverTime"))
        .and_then(Value::as_u64)
        .unwrap_or(local_epoch);
    let clock_skew_seconds = epoch_distance(local_epoch, server_epoch);
    let commands = root
        .get("commands")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !commands.is_empty() {
        let mut acks = Vec::new();
        for command in commands {
            let id = command.get("id").and_then(Value::as_str).unwrap_or("");
            let action = command.get("action").and_then(Value::as_str).unwrap_or("");
            let payload = command.get("payload").cloned().unwrap_or_else(|| json!({}));
            let local = match action {
                "upsert" => {
                    json!({"action":"upsert","rule":payload.get("rule").cloned().unwrap_or(Value::Null)})
                }
                "start" | "stop" | "delete" => {
                    json!({"action":action,"id":payload.get("id").and_then(Value::as_str).unwrap_or("")})
                }
                _ => json!({"action":"invalid"}),
            };
            let result = if command_has_timed_rule(&command)
                && clock_skew_seconds > MAX_PORTMAP_CLOCK_SKEW_SECONDS
            {
                json!({
                    "ok": false,
                    "errorCode": "clock_skew",
                    "error": format!(
                        "router clock differs from Hub by {} seconds; timed rule was not applied",
                        clock_skew_seconds
                    ),
                    "clockSkewSeconds": clock_skew_seconds,
                    "serverEpoch": server_epoch,
                    "routerEpoch": local_epoch
                })
            } else {
                ctl_request(Path::new(&config.relay_socket), &local)
                    .unwrap_or_else(|e| json!({"ok":false,"error":e.to_string()}))
            };
            acks.push(json!({"id":id,"ok":result.get("ok").and_then(Value::as_bool).unwrap_or(false),"result":result}));
        }
        post_json(
            client,
            config,
            &format!("/api/router/portmaps/ack?router={}", router),
            &json!({"acks":acks}),
        )
        .await?;
        state.last_command_at = now_epoch();
    }
    if Path::new(&config.relay_socket).exists() {
        let relay = ctl_request(
            Path::new(&config.relay_socket),
            &json!({"action":"status", "scope":"portmap"}),
        )?;
        post_json(
            client,
            config,
            &format!("/api/router/portmaps/status?router={}", router),
            &relay,
        )
        .await?;
    }
    Ok(())
}

async fn sync_stun(client: &Client, config: &AgentConfig, state: &mut AgentState) -> Result<()> {
    let router = url_encode(&config.router_name);
    let root = get_json(
        client,
        config,
        &format!("/api/router/stun/commands?router={}&limit=20", router),
    )
    .await?;
    let commands = root
        .get("commands")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !commands.is_empty() {
        let mut acks = Vec::new();
        for command in commands {
            let id = command.get("id").and_then(Value::as_str).unwrap_or("");
            let action = command.get("action").and_then(Value::as_str).unwrap_or("");
            let payload = command.get("payload").cloned().unwrap_or_else(|| json!({}));
            let local = match action {
                "upsert" => json!({
                    "action":"upsert",
                    "rule":payload.get("rule").cloned().unwrap_or(Value::Null)
                }),
                "start" | "stop" | "delete" => json!({
                    "action":action,
                    "id":payload.get("id").and_then(Value::as_str).unwrap_or("")
                }),
                _ => json!({"action":"invalid"}),
            };
            let result = ctl_request(Path::new(&config.relay_socket), &local)
                .unwrap_or_else(|e| json!({"ok":false,"error":e.to_string()}));
            acks.push(json!({
                "id":id,
                "ok":result.get("ok").and_then(Value::as_bool).unwrap_or(false),
                "result":result
            }));
        }
        post_json(
            client,
            config,
            &format!("/api/router/stun/ack?router={}", router),
            &json!({"acks":acks}),
        )
        .await?;
        state.last_command_at = now_epoch();
    }
    let relay = if Path::new(&config.relay_socket).exists() {
        match ctl_request(
            Path::new(&config.relay_socket),
            &json!({"action":"status", "scope":"stun"}),
        ) {
            Ok(mut value) => {
                value["relayDaemonHealthy"] = Value::Bool(true);
                value
            }
            Err(error) => degraded_stun_status(format!("Relay daemon status failed: {error}")),
        }
    } else {
        degraded_stun_status(format!(
            "Relay daemon socket is missing: {}",
            config.relay_socket
        ))
    };
    let healthy = relay.get("relayDaemonHealthy").and_then(Value::as_bool) == Some(true);
    post_json(
        client,
        config,
        &format!("/api/router/stun/status?router={}", router),
        &relay,
    )
    .await?;
    if !healthy {
        bail!(
            "{}",
            relay
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Relay daemon is unavailable")
        );
    }
    Ok(())
}

fn degraded_stun_status(error: String) -> Value {
    json!({
        "ok": false,
        "relayDaemonHealthy": false,
        "stunStatusFresh": false,
        "error": error,
        "rules": [],
    })
}

#[cfg(test)]
mod stun_status_tests {
    use super::*;

    #[test]
    fn missing_daemon_is_explicit_and_never_looks_like_an_empty_healthy_snapshot() {
        let status = degraded_stun_status("socket missing".into());
        assert_eq!(status["ok"], false);
        assert_eq!(status["relayDaemonHealthy"], false);
        assert_eq!(status["stunStatusFresh"], false);
        assert_eq!(status["rules"], json!([]));
        assert_eq!(status["error"], "socket missing");
    }
}

async fn sync_wireguard(
    client: &Client,
    config: &AgentConfig,
    state: &mut AgentState,
) -> Result<()> {
    let router = url_encode(&config.router_name);
    let root = get_json(
        client,
        config,
        &format!("/api/router/wireguard/commands?router={}&limit=10", router),
    )
    .await?;
    let commands = root
        .get("commands")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !commands.is_empty() {
        let mut acks = Vec::new();
        for command in commands {
            let id = command.get("id").and_then(Value::as_str).unwrap_or("");
            let action = command.get("action").and_then(Value::as_str).unwrap_or("");
            let payload = command.get("payload").cloned().unwrap_or_else(|| json!({}));
            let revision = command
                .get("revision")
                .or_else(|| payload.get("revision"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let endpoint_action = action == "endpoint";
            let result: Result<Value> = if endpoint_action {
                (|| -> Result<Value> {
                    let update: crate::wireguard::WireGuardEndpointUpdate =
                        serde_json::from_value(payload.clone())
                            .context("invalid WireGuard endpoint update")?;
                    let updated = crate::wireguard::apply_endpoint_update(
                        &mut state.wireguard_endpoint_profiles,
                        &update,
                    )?;
                    Ok(json!({
                        "ok": true,
                        "profileId": updated.id,
                        "endpointSource": updated.endpoint_source,
                        "owner": updated.owner,
                        "wanId": updated.wan_id,
                        "endpointRevision": updated.endpoint_revision,
                        "resolvedEndpoint": updated.resolved_endpoint,
                    }))
                })()
            } else if revision < state.wireguard_revision {
                Err(anyhow!("stale WireGuard revision"))
            } else if revision == state.wireguard_revision && revision > 0 {
                Ok(state.wireguard_apply_result.clone().unwrap_or_else(|| {
                    json!({
                        "ok": true,
                        "idempotent": true,
                        "revision": revision,
                        "interfaceName": state.wireguard_interface,
                    })
                }))
            } else {
                (|| -> Result<Value> {
                    match action {
                        "apply" => {
                            let desired_value =
                                payload.get("server").cloned().unwrap_or(Value::Null);
                            let mut desired: crate::wireguard::WireGuardServerDesired =
                                serde_json::from_value(desired_value)
                                    .context("invalid WireGuard server document")?;
                            desired.revision = revision;
                            let applied = crate::wireguard::apply_server(&desired)?;
                            let value = serde_json::to_value(&applied)?;
                            state.wireguard_interface = applied.interface_name.clone();
                            state.wireguard_endpoint_profiles = desired.endpoint_profiles.clone();
                            Ok(value)
                        }
                        "stop" => {
                            let interface = payload
                                .get("interfaceName")
                                .and_then(Value::as_str)
                                .filter(|value| !value.is_empty())
                                .map(str::to_string)
                                .unwrap_or_else(|| {
                                    if state.wireguard_interface.is_empty() {
                                        "labwg0".into()
                                    } else {
                                        state.wireguard_interface.clone()
                                    }
                                });
                            crate::wireguard::stop_server(&interface)?;
                            state.wireguard_interface = interface.clone();
                            Ok(
                                json!({"ok":true,"interfaceName":interface,"enabled":false,"revision":revision,"controlBackend":"kernel-netlink"}),
                            )
                        }
                        "delete" => {
                            let interface = payload
                                .get("interfaceName")
                                .and_then(Value::as_str)
                                .filter(|value| !value.is_empty())
                                .map(str::to_string)
                                .unwrap_or_else(|| {
                                    if state.wireguard_interface.is_empty() {
                                        "labwg0".into()
                                    } else {
                                        state.wireguard_interface.clone()
                                    }
                                });
                            crate::wireguard::delete_server(&interface)?;
                            state.wireguard_interface = interface.clone();
                            Ok(
                                json!({"ok":true,"interfaceName":interface,"deleted":true,"revision":revision,"controlBackend":"kernel-netlink"}),
                            )
                        }
                        _ => Err(anyhow!("unsupported WireGuard action")),
                    }
                })()
            };
            match result {
                Ok(value) => {
                    if !endpoint_action && revision > state.wireguard_revision {
                        state.wireguard_revision = revision;
                        state.wireguard_apply_result = Some(value.clone());
                    }
                    acks.push(json!({"id":id,"ok":true,"revision":revision,"result":value}));
                }
                Err(error) => {
                    let error_text = format!("{error:#}");
                    if action == "apply" && revision >= state.wireguard_revision {
                        state.wireguard_apply_result = Some(json!({
                            "ok": false,
                            "revision": revision,
                            "error": error_text.clone(),
                        }));
                    }
                    acks.push(json!({"id":id,"ok":false,"revision":revision,"result":{"ok":false,"error":error_text}}));
                }
            }
        }
        post_json(
            client,
            config,
            &format!("/api/router/wireguard/ack?router={}", router),
            &json!({"acks":acks}),
        )
        .await?;
        state.last_command_at = now_epoch();
    }
    let capability = crate::wireguard::detect_wireguard();
    post_json(
        client,
        config,
        &format!("/api/router/wireguard/status?router={}", router),
        &json!({
            "revision": state.wireguard_revision,
            "interfaceName": state.wireguard_interface,
            "applyResult": state.wireguard_apply_result,
            "capability": capability,
            "endpointProfiles": state.wireguard_endpoint_profiles,
        }),
    )
    .await?;
    Ok(())
}

async fn tcp_session_ctl(config: &AgentConfig, request: Value) -> Value {
    let socket_path = PathBuf::from(&config.relay_socket);
    match tokio::task::spawn_blocking(move || ctl_request(&socket_path, &request)).await {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => json!({"ok":false,"error":error.to_string()}),
        Err(error) => json!({"ok":false,"error":format!("本地测试任务异常：{}", error)}),
    }
}

async fn sync_tcp_session_test(client: &Client, config: &AgentConfig) -> Result<()> {
    let router = url_encode(&config.router_name);
    let root = get_json(
        client,
        config,
        &format!(
            "/api/router/tcp-session-test/commands?router={}&limit=5",
            router
        ),
    )
    .await?;
    let commands = root
        .get("commands")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !commands.is_empty() {
        let mut acknowledgements = Vec::new();
        for command in commands {
            let command_id = command.get("id").and_then(Value::as_str).unwrap_or("");
            let action = command.get("action").and_then(Value::as_str).unwrap_or("");
            let payload = command.get("payload").cloned().unwrap_or_else(|| json!({}));
            let local = match action {
                "start" => json!({
                    "action": "tcp_session_start",
                    "taskId": payload.get("taskId").cloned().unwrap_or(Value::Null),
                    "config": payload.get("config").cloned().unwrap_or(Value::Null),
                }),
                "stop" => json!({
                    "action": "tcp_session_stop",
                    "taskId": payload.get("taskId").cloned().unwrap_or(Value::Null),
                }),
                _ => json!({"action":"invalid"}),
            };
            let result = tcp_session_ctl(config, local).await;
            acknowledgements.push(json!({
                "id": command_id,
                "ok": result.get("ok").and_then(Value::as_bool).unwrap_or(false),
                "result": result,
            }));
        }
        post_json(
            client,
            config,
            "/api/router/tcp-session-test/ack",
            &json!({"acks":acknowledgements}),
        )
        .await?;
    }

    if Path::new(&config.relay_socket).exists() {
        let status = tcp_session_ctl(config, json!({"action":"tcp_session_status"})).await;
        if status
            .get("id")
            .and_then(Value::as_str)
            .map(|id| !id.is_empty())
            .unwrap_or(false)
        {
            post_json_once(
                client,
                config,
                "/api/router/tcp-session-test/status",
                &status,
            )
            .await?;
        }
    }
    Ok(())
}

async fn agent_cycle(client: &Client, config: &AgentConfig, state: &mut AgentState) -> Result<()> {
    let user_list = match collect_user_list().await {
        Ok(value) => value,
        Err(error) => {
            log_limited(config, state, "WARN", "terminal-user-list", &format!("terminal inventory unavailable: {error:#}"));
            json!({"list":[],"total":0,"terminalCollection":{"coverage":"failed","observedAt":now_epoch(),
                "sources":{"userList":"failed"},"evidence":{}}})
        }
    };
    queue_device_events(state, &user_list);
    post_json_once(client, config, "/hook/ruijie/devices", &user_list).await?;
    flush_device_events(client, config, state).await;
    post_json_once(client, config, "/api/router/push", &router_snapshot(config)).await?;
    state.last_success_at = now_epoch();
    state.update_state = "idle".into();
    state.update_message.clear();
    Ok(())
}

pub async fn run(args: &[String], once: bool) -> Result<()> {
    let config = load_config(&config_path(args))?;
    let state_path = PathBuf::from(&config.state_path);
    let mut state = load_state(&state_path);
    let client = http_client()?;
    let (fast_metadata, fast_metadata_rx) = tokio::sync::watch::channel(FastDashboardMetadata {
        online_devices: state.devices.len(),
        storage_percent: state.storage_percent,
    });
    let _fast_dashboard = if once {
        None
    } else {
        Some(start_fast_dashboard(&config, fast_metadata_rx)?)
    };
    let mut last_agent_cycle_at = 0u64;
    let mut last_status_at = 0u64;
    log_line(&config, "INFO", "Rust agent started");
    let _tcp_session_sync = if once {
        None
    } else {
        let tcp_client = client.clone();
        let tcp_config = config.clone();
        Some(tokio::spawn(async move {
            let mut last_error_log = 0u64;
            loop {
                if let Err(error) = sync_tcp_session_test(&tcp_client, &tcp_config).await {
                    let now = now_epoch();
                    if now.saturating_sub(last_error_log) >= 30 {
                        log_line(
                            &tcp_config,
                            "WARN",
                            &format!("TCP 峰值连接数测试同步暂时失败：{:#}", error),
                        );
                        last_error_log = now;
                    }
                }
                sleep(Duration::from_secs(1)).await;
            }
        }))
    };
    // Child control is sequential within its own lane, independent of slow
    // inventory, STUN, WireGuard, and RDPI work in the housekeeping cycle.
    let _child_control = if once {
        None
    } else {
        let child_client = client.clone();
        let child_config = config.clone();
        Some(tokio::spawn(async move {
            let mut last_error_log = 0u64;
            loop {
                if let Err(error) = sync_child_guard(&child_client, &child_config).await {
                    let now = now_epoch();
                    if now.saturating_sub(last_error_log) >= 30 {
                        let text = redact(
                            &format!("child guard command: {:#}", error),
                            &child_config.hook_token,
                        );
                        log_line(&child_config, "WARN", &text);
                        last_error_log = now;
                    }
                }
                sleep(Duration::from_secs(1)).await;
            }
        }))
    };
    let _child_statistics = if once {
        None
    } else {
        let usage_client = client.clone();
        let usage_config = config.clone();
        Some(tokio::spawn(async move {
            let mut last_error_log = 0u64;
            loop {
                if let Err(error) = sync_usage_stats(&usage_client, &usage_config).await {
                    let now = now_epoch();
                    if now.saturating_sub(last_error_log) >= 30 {
                        let text = redact(
                            &format!("usage stats: {:#}", error),
                            &usage_config.hook_token,
                        );
                        log_line(&usage_config, "WARN", &text);
                        last_error_log = now;
                    }
                }
                // Sampling/push functions retain their 5 s / 30 s watermarks;
                // only their scheduling is independent of housekeeping now.
                sleep(Duration::from_secs(1)).await;
            }
        }))
    };
    loop {
        let now = now_epoch();
        let was_unhealthy = !state.last_error.is_empty();
        let mut errors = Vec::new();
        // Presence, command delivery and daemon runtime are independent of the
        // slower full inventory cycle, so APP update/cleanup responds in 3–5 s.
        let status_due = once
            || last_status_at == 0
            || now.saturating_sub(last_status_at) >= config.status_interval_seconds.clamp(3, 5);
        if status_due {
            if once {
                if let Err(error) = sync_tcp_session_test(&client, &config).await {
                    let text = redact(
                        &format!("TCP 峰值连接数测试同步：{:#}", error),
                        &config.hook_token,
                    );
                    log_limited(&config, &mut state, "WARN", "tcp-session-test", &text);
                    errors.push(text);
                }
            }
            match sync_agent_update(&client, &config, &mut state).await {
                Ok(_) => {}
                Err(error) => log_limited(
                    &config,
                    &mut state,
                    "WARN",
                    "agent-command-check",
                    &format!("agent command check skipped: {:#}", error),
                ),
            }
            if let Err(error) = report_agent_status(&client, &config, &mut state).await {
                let text = redact(&format!("agent status: {:#}", error), &config.hook_token);
                log_limited(&config, &mut state, "WARN", "agent-status", &text);
                errors.push(text);
            }
            if let Err(error) = sync_portmaps(&client, &config, &mut state).await {
                let text = redact(&format!("portmap status: {:#}", error), &config.hook_token);
                log_limited(&config, &mut state, "WARN", "portmap-status", &text);
                errors.push(text);
            }
            if let Err(error) = sync_stun(&client, &config, &mut state).await {
                let text = redact(&format!("stun status: {:#}", error), &config.hook_token);
                log_limited(&config, &mut state, "WARN", "stun-status", &text);
                errors.push(text);
            }
            if let Err(error) = sync_wireguard(&client, &config, &mut state).await {
                let text = redact(
                    &format!("wireguard status: {:#}", error),
                    &config.hook_token,
                );
                log_limited(&config, &mut state, "WARN", "wireguard-status", &text);
                errors.push(text);
            }
            if let Err(error) = if once {
                sync_child_guard(&client, &config).await
            } else {
                Ok(())
            } {
                let text = redact(
                    &format!("child guard command: {:#}", error),
                    &config.hook_token,
                );
                log_limited(&config, &mut state, "WARN", "child-guard-command", &text);
                errors.push(text);
            }
            if let Err(error) = sync_rdpi(&client, &config).await {
                let text = redact(&format!("rdpi sync: {:#}", error), &config.hook_token);
                log_limited(&config, &mut state, "WARN", "rdpi-sync", &text);
            }
            if let Err(error) = sync_rdpi_commands(&client, &config, &mut state).await {
                let text = redact(&format!("rdpi command: {:#}", error), &config.hook_token);
                log_limited(&config, &mut state, "WARN", "rdpi-command", &text);
                errors.push(text);
            }
            last_status_at = now;
        }
        if once
            || last_agent_cycle_at == 0
            || now.saturating_sub(last_agent_cycle_at) >= config.interval_seconds.clamp(5, 300)
        {
            if let Err(error) = agent_cycle(&client, &config, &mut state).await {
                let text = redact(&format!("{:#}", error), &config.hook_token);
                log_limited(&config, &mut state, "ERROR", "agent-cycle", &text);
                errors.push(text);
            }
            last_agent_cycle_at = now;
        }
        let dashboard_due = once
            || state.last_dashboard_fast_at == 0
            || now.saturating_sub(state.last_dashboard_fast_at)
                >= config.dashboard_interval_seconds.clamp(2, 30);
        if dashboard_due {
            if let Err(error) = sync_router_dashboard(&client, &config, &mut state, once).await {
                let text = redact(
                    &format!("router dashboard: {:#}", error),
                    &config.hook_token,
                );
                log_limited(&config, &mut state, "WARN", "router-dashboard", &text);
                errors.push(text);
            }
        }
        // Usage sampling is its own cadence (5s sample / 30s push / 5min sniffer
        // re-assert), so it only enters the loop when one of those is due. The
        // minute buckets live in `minute_stats` for the whole process, not here:
        // nothing in this loop may rebuild them.
        if once {
            if let Err(error) = sync_usage_stats(&client, &config).await {
                let text = redact(&format!("usage stats: {:#}", error), &config.hook_token);
                log_limited(&config, &mut state, "WARN", "usage-stats", &text);
                errors.push(text);
            }
        }
        if errors.is_empty() {
            if was_unhealthy {
                log_line(&config, "INFO", "sync recovered");
            }
            state.last_error.clear();
            state.last_success_at = now_epoch();
        } else {
            state.last_error = errors.join(" | ");
        }
        fast_metadata.send_replace(FastDashboardMetadata {
            online_devices: state.devices.len(),
            storage_percent: state.storage_percent,
        });
        save_json(&state_path, &state)?;
        if once {
            return if state.last_error.is_empty() {
                Ok(())
            } else {
                Err(anyhow!(state.last_error))
            };
        }
        sleep(Duration::from_secs(1)).await;
    }
}

pub fn configure(args: &[String]) -> Result<()> {
    let hub = arg_value(args, "--hub")
        .ok_or_else(|| anyhow!("missing --hub"))?
        .trim_end_matches('/')
        .to_string();
    let hook_token =
        arg_value(args, "--hook-token").ok_or_else(|| anyhow!("missing --hook-token"))?;
    if hook_token.trim().is_empty() {
        bail!("HOOK_TOKEN is empty");
    }
    let name = arg_value(args, "--name").unwrap_or_else(|| "router".into());
    let path = config_path(args);
    let mut config = if path.exists() {
        serde_json::from_slice::<AgentConfig>(&fs::read(&path)?).unwrap_or_default()
    } else {
        AgentConfig::default()
    };
    config.hub_url = hub;
    config.hook_token = hook_token.trim().to_string();
    config.router_name = name;
    config.state_path = DEFAULT_AGENT_STATE.into();
    config.log_path = DEFAULT_AGENT_LOG.into();
    save_json(&path, &config)?;
    println!("agent configuration saved");
    Ok(())
}

pub async fn doctor(args: &[String]) -> Result<()> {
    let path = config_path(args);
    let config = load_config(&path)?;
    let dev_sta = Command::new("dev_sta").arg("--help").output().is_ok();
    let ip = Command::new("ip").arg("-V").output().is_ok() || Path::new("/sbin/ip").exists();
    let state = load_state(Path::new(&config.state_path));
    println!(
        "{}",
        serde_json::to_string_pretty(
            &json!({"ok":dev_sta&&ip,"config":path,"hub":config.hub_url,"router":config.router_name,"devSta":dev_sta,"ip":ip,"lastSuccessAt":state.last_success_at,"lastError":state.last_error,"token":"***"})
        )?
    );
    if !dev_sta || !ip {
        bail!("router environment check failed");
    }
    Ok(())
}

pub async fn test_hub(args: &[String]) -> Result<()> {
    let config = load_config(&config_path(args))?;
    let root = get_json(&http_client()?, &config, "/api/sync/revision").await?;
    println!("{}", serde_json::to_string_pretty(&root)?);
    Ok(())
}

pub fn print_status(args: &[String]) -> Result<()> {
    let config = load_config(&config_path(args))?;
    let state = load_state(Path::new(&config.state_path));
    println!(
        "{}",
        serde_json::to_string_pretty(
            &json!({"hub":config.hub_url,"router":config.router_name,"lastSuccessAt":state.last_success_at,"lastError":state.last_error,"deviceCount":state.devices.len(),"token":"***"})
        )?
    );
    Ok(())
}

#[cfg(test)]
mod local_telemetry_tests {
    use super::*;

    fn terminal_payload(row: Value, coverage: &str, evidence: Value) -> Value {
        json!({"list":[row],"terminalCollection":{"coverage":coverage,"evidence":evidence}})
    }

    #[test]
    fn terminal_absence_and_unconfirmed_state_never_generate_offline() {
        let mac = "02:11:22:33:44:55";
        let mut state = AgentState::default();
        queue_device_events(&mut state, &terminal_payload(json!({"mac":mac,"status":"ONLINE"}), "partial", json!({})));
        state.pending_events.clear();
        for coverage in ["partial", "failed"] {
            queue_device_events(&mut state, &terminal_payload(json!({"mac":mac,"status":"ONLINE_UNCONFIRM"}), coverage, json!({})));
            queue_device_events(&mut state, &json!({"list":[],"terminalCollection":{"coverage":coverage,"evidence":{}}}));
        }
        assert!(state.pending_events.is_empty());
    }

    #[test]
    fn terminal_explicit_offline_and_wireless_evidence_are_capability_driven() {
        let mac = "02:11:22:33:44:55";
        let mut state = AgentState::default();
        let evidence = json!({"wirelessStations":[{"mac":mac,"associated":true}]});
        queue_device_events(&mut state, &terminal_payload(json!({"mac":mac}), "failed", evidence));
        assert!(state.devices.contains_key(mac));
        state.pending_events.clear();
        queue_device_events(&mut state, &terminal_payload(json!({"mac":mac,"status":"OFFLINE"}), "complete", json!({})));
        assert_eq!(state.pending_events[0]["event"], "offline");
    }

    #[test]
    fn terminal_new_firmware_online_without_evidence_is_unknown() {
        let mac = "02:11:22:33:44:55";
        let mut state = AgentState::default();
        let payload = json!({"list":[{"mac":mac,"status":"ONLINE"}],
            "terminalCollection":{"coverage":"partial","sources":{"wireless":"ok","fdb":"ok"},"evidence":{}}});
        queue_device_events(&mut state, &payload);
        assert!(!state.devices.contains_key(mac));
        assert!(state.unknown_devices.contains_key(mac));
        assert!(state.pending_events.is_empty());
    }

    #[test]
    fn terminal_unknown_recovery_does_not_emit_duplicate_online() {
        let mac = "02:11:22:33:44:55";
        let mut state = AgentState::default();
        queue_device_events(&mut state, &terminal_payload(json!({"mac":mac,"status":"ONLINE"}), "partial", json!({})));
        state.pending_events.clear();
        queue_device_events(&mut state, &json!({"list":[],"terminalCollection":{"coverage":"partial","evidence":{}}}));
        assert!(state.unknown_devices.contains_key(mac));
        assert!(state.pending_events.is_empty());
        queue_device_events(&mut state, &terminal_payload(json!({"mac":mac,"status":"ONLINE"}), "partial", json!({})));
        assert!(state.devices.contains_key(mac));
        assert!(!state.unknown_devices.contains_key(mac));
        assert!(state.pending_events.is_empty());
    }

    #[test]
    fn terminal_mac_evidence_rejects_malformed_values() {
        assert!(evidence_mac("02:11:22:33:44:55").is_some());
        assert!(evidence_mac("02-11-22-33-44-55").is_some());
        assert!(evidence_mac("not-a-mac").is_none());
    }

    #[test]
    fn agent_wan_capability_advertises_real_lines_and_clears_failures() {
        let snapshot = serde_json::from_value(json!({
            "wans": [
                {"wanId": "wan", "logicalInterface": "wan", "l3Device": "eth0", "kind": "ethernet", "devices": ["eth0"], "addresses": [], "gateways": [], "routeTables": [], "mwan3Member": null, "up": true, "defaultV4": true, "defaultV6": true},
                {"wanId": "wan1", "logicalInterface": "wan1", "l3Device": "eth1", "kind": "ethernet", "devices": ["eth1"], "addresses": [], "gateways": [], "routeTables": [], "mwan3Member": null, "up": false, "defaultV4": false, "defaultV6": false}
            ],
            "defaultWanIdV4": "wan",
            "defaultWanIdV6": "wan",
            "observedAt": 1,
            "source": "test"
        }))
        .unwrap();
        let capability = agent_wan_capability(Ok(snapshot));
        assert_eq!(capability["wanIds"], json!(["wan"]));
        assert_eq!(
            capability["capabilities"],
            json!([
                "relay.multiWan",
                "relay.wanTelemetry",
                "relay.perWanTcpSession",
                "relay.wanDdns",
                "relay.wanStun"
            ])
        );
        assert_eq!(
            agent_wan_capability(Err(anyhow!("discovery unavailable"))),
            json!({"capabilities": [], "wanIds": []})
        );
    }

    #[test]
    fn router_credentials_keep_each_wan_scoped() {
        let payload = router_credentials_from_network(
            &json!({
                "wan": {"username": "wan-user", "password": "wan-secret"},
                "wan1": {"username": "wan1-user", "password": "wan1-secret"},
                "lan": {"mac": "00:11:22:33:44:55"}
            }),
            7,
        );
        assert_eq!(payload["username"], "wan-user");
        assert_eq!(payload["password"], "wan-secret");
        assert_eq!(payload["wans"][0]["wanId"], "wan");
        assert_eq!(payload["wans"][1]["wanId"], "wan1");
        assert_eq!(payload["wans"][1]["username"], "wan1-user");
        assert_eq!(payload["wans"][1]["passwordConfigured"], true);
        assert_eq!(payload["refreshNonce"], 7);
    }

    #[test]
    fn fast_schema_accepts_real_zero_but_rejects_missing_metrics() {
        assert!(validate_fast_telemetry(&json!({"cpu_usage":0,"memutil":0,"runtime":123})).is_ok());
        assert!(validate_fast_telemetry(
            &json!({"cpuutil":"12.5%","memutil":"68","runtime":"123"})
        )
        .is_ok());
        assert!(validate_fast_telemetry(&json!({"cpu_usage":0,"memutil":0,"runtime":0})).is_err());
        for payload in [
            Value::Null,
            json!({}),
            json!({"cpu_usage":12,"runtime":123}),
            json!({"cpu_usage":"NaN","memutil":68,"runtime":123}),
        ] {
            assert!(validate_fast_telemetry(&payload).is_err());
        }
    }

    #[tokio::test]
    async fn empty_success_and_empty_object_use_real_procfs_metrics() {
        let config = AgentConfig {
            router_name: "BE50".into(),
            ..AgentConfig::default()
        };
        let metadata = FastDashboardMetadata {
            online_devices: 7,
            storage_percent: Some(27.0),
        };
        for body in [r#"{"message":"success","data":null}"#, "{}"] {
            let mut state = AgentState::default();
            let command = (
                "/bin/sh".into(),
                vec!["-c".into(), format!("printf '%s' '{}'", body)],
            );
            let payload = collect_fast_dashboard_payload(&config, &mut state, metadata, &command)
                .await
                .unwrap();
            assert!(
                state.local_cpu_total > 0,
                "invalid vendor payload must read procfs"
            );
            assert!(payload["telemetry"]["memoryPercent"].as_f64().unwrap() > 0.0);
            assert!(payload["telemetry"]["uptimeSeconds"].as_u64().unwrap() > 0);
            assert_eq!(payload["telemetry"]["onlineDeviceCount"], 7);
        }
    }

    #[test]
    fn partial_vendor_wan_keeps_valid_rates_and_falls_back_per_field() {
        let config = AgentConfig {
            router_name: "BE50".into(),
            ..AgentConfig::default()
        };
        let metadata = FastDashboardMetadata {
            online_devices: 7,
            storage_percent: Some(27.0),
        };
        let mut state = AgentState::default();
        let fast =
            json!({"cpu_usage":23,"memutil":68,"runtime":1234,"wan_stat":{"wans":{"tx_rate":12}}});
        let value = fast_telemetry_with_local_fallback(&config, &mut state, &fast, metadata);
        assert_eq!(value["cpuPercent"], 23.0);
        // eWeb 的速率字段本身就是 bit/s，不做二次 ×8。
        assert_eq!(value["wan"]["uploadBps"], 12);
        assert!(value["wan"].get("downloadRaw").is_none());
        assert!(
            state.local_cpu_total > 0,
            "missing fields must read actual procfs rather than fabricate zero"
        );
    }

    #[test]
    fn be72pro_eweb_fast_rates_are_not_multiplied_twice() {
        // 2026-11-24 BE72Pro 实测：dev_sta get -m ws_sysinfo '{"get":"fast"}'
        // wan_stat.wan 只有 up/down（bit/s），与 total_up 字节增量 ×8 同量级。
        // 1 秒窗口 total_up 增 4627 字节 → 37016 bit/s，上报 up=24372 同量级。
        let fast = json!({
            "cpu_usage": 14.0,
            "memutil": 44.0,
            "runtime": 365420,
            "wan_stat": {"wan": {
                "up": "24372",
                "down": "19361",
                "total_up": "3672912896",
                "total_down": "13989216196"
            }}
        });
        let telemetry = telemetry_from_fast(&fast, 30, None);
        assert_eq!(telemetry["wan"]["uploadBps"], 24372);
        assert_eq!(telemetry["wan"]["downloadBps"], 19361);
        assert_eq!(telemetry["wan"]["totalUploadBytes"], 3672912896u64);
        // 同一帧经 HUB eWeb WS 通道 normalize_fast_message 得到同样的 bit/s，
        // 两条通道不再差 8 倍。
        assert_eq!(telemetry["wan"]["uploadBps"].as_u64().unwrap(), 24372);
    }

    #[test]
    fn fast_wan_aggregate_is_not_replaced_by_first_per_wan_row() {
        let fast = json!({
            "wan_stat": {
                "wan": {"up": 100, "down": 200, "total_up": 1000, "total_down": 2000},
                "wans": {
                    "wan": {"up": 60, "down": 120, "total_up": 600, "total_down": 1200},
                    "wan1": {"up": 40, "down": 80, "total_up": 400, "total_down": 800}
                }
            }
        });
        let telemetry = telemetry_from_fast(&fast, 0, None);
        assert_eq!(telemetry["wan"]["uploadBps"], 100);
        assert_eq!(telemetry["wan"]["downloadBps"], 200);
        assert_eq!(telemetry["wan"]["totalUploadBytes"], 1000);
        assert_eq!(telemetry["wans"][0]["wanId"], "wan");
        assert_eq!(telemetry["wans"][1]["wanId"], "wan1");
    }

    #[test]
    fn fast_wan_metrics_sum_per_wan_rows_without_an_aggregate() {
        let fast = json!({
            "wan_stat": {
                "wans": {
                    "wan": {"up": 60, "down": 120, "total_up": 600, "total_down": 1200},
                    "wan1": {"up": 40, "down": 80, "total_up": 400, "total_down": 800}
                }
            }
        });
        let telemetry = telemetry_from_fast(&fast, 0, None);
        assert_eq!(telemetry["wan"]["uploadBps"], 100);
        assert_eq!(telemetry["wan"]["downloadBps"], 200);
        assert_eq!(telemetry["wan"]["totalUploadBytes"], 1000);
        assert_eq!(telemetry["wan"]["totalDownloadBytes"], 2000);
    }

    #[test]
    fn procfs_wan_byte_counters_follow_the_bits_per_second_contract() {
        assert_eq!(wan_rate_bps(2000, 1000, 2), 4000);
        assert_eq!(wan_rate_bps(500, 1000, 2), 0);
    }

    #[tokio::test]
    async fn be50_fast_payload_never_advertises_ipv6_connection_counts() {
        let config = AgentConfig {
            router_name: "BE50".into(),
            ..AgentConfig::default()
        };
        let metadata = FastDashboardMetadata {
            online_devices: 7,
            storage_percent: Some(27.0),
        };
        let mut state = AgentState::default();
        let command = (
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "printf '%s' '{\"cpu_usage\":23,\"memutil\":68,\"runtime\":1234}'".into(),
            ],
        );
        let payload = collect_fast_dashboard_payload(&config, &mut state, metadata, &command)
            .await
            .unwrap();
        assert!(payload["telemetry"]["connections"].get("ipv6").is_none());
        assert!(payload["telemetry"]["connections"]
            .get("ipv6Half")
            .is_none());
    }

    #[tokio::test]
    async fn vendor_fast_command_has_a_deadline() {
        let started = std::time::Instant::now();
        let args = vec!["-c".to_string(), "exec sleep 2".to_string()];
        assert!(
            bounded_command_json("/bin/sh", &args, Duration::from_millis(50))
                .await
                .is_err()
        );
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn fast_publication_continues_while_control_thread_is_blocked() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(8);
            let mut received = Vec::new();
            while received.len() < 3 && std::time::Instant::now() < deadline {
                let (mut stream, _) = match listener.accept() {
                    Ok(value) => value,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(error) => panic!("fake Hub accept: {}", error),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    let mut byte = [0u8];
                    stream.read_exact(&mut byte).unwrap();
                    headers.push(byte[0]);
                    assert!(headers.len() < 8192);
                }
                let headers = String::from_utf8(headers).unwrap();
                let length: usize = headers
                    .lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse().unwrap())
                    })
                    .unwrap();
                let mut body = vec![0u8; length];
                stream.read_exact(&mut body).unwrap();
                received.push((
                    std::time::Instant::now(),
                    serde_json::from_slice::<Value>(&body).unwrap(),
                ));
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}").unwrap();
            }
            received
        });
        let config = AgentConfig {
            hub_url: format!("http://{}", address),
            router_name: "BE50".into(),
            ..AgentConfig::default()
        };
        let (metadata, receiver) = tokio::sync::watch::channel(FastDashboardMetadata {
            online_devices: 7,
            storage_percent: Some(27.0),
        });
        let command = (
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "printf '%s' '{\"cpu_usage\":23,\"memutil\":68,\"runtime\":1234}'".into(),
            ],
        );
        let worker = start_fast_dashboard_with_command(&config, receiver, command).unwrap();
        // This is the actual blocking behavior of vendor commands in the main
        // control task; no async yield is available to rescue that executor.
        std::thread::sleep(Duration::from_secs(5));
        drop(metadata);
        worker.join().unwrap();
        let received = server.join().unwrap();
        assert_eq!(
            received.len(),
            3,
            "fresh pushes must occur during slow control work"
        );
        for pair in received.windows(2) {
            assert!(pair[1].0.duration_since(pair[0].0) < Duration::from_millis(2500));
            assert!(
                pair[1].1["telemetryEpoch"].as_u64().unwrap()
                    > pair[0].1["telemetryEpoch"].as_u64().unwrap()
            );
        }
        for (_, payload) in received {
            assert_eq!(payload["router"], "BE50");
            assert_eq!(payload["telemetry"]["cpuPercent"], 23.0);
            assert_eq!(payload["telemetry"]["memoryPercent"], 68.0);
            assert_eq!(payload["telemetry"]["onlineDeviceCount"], 7);
            assert!(payload.get("details").is_none());
            assert!(payload.get("ddnsAddress").is_none());
        }
    }

    const STAT_A: &str = "cpu  12631344 0 10923736 237436470 293 0 660503 0 0 0\ncpu0 6515314 0 4512333 119261354 129 0 537043 0 0 0\n";
    const STAT_B: &str = "cpu  12631844 0 10923736 237436970 293 0 660503 0 0 0\ncpu0 6515314 0 4512333 119261354 129 0 537043 0 0 0\n";
    const MEMINFO: &str = "MemTotal:         452696 kB\nMemFree:          105352 kB\nMemAvailable:     149624 kB\nBuffers:            9652 kB\n";
    const DEV: &str = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  eth5: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\nNodeBabyLink: 44103024  312486    0    0    0     0          0         0 65631867  376238    0    0    0     0       0          0\nbr-wan: 1321998294 5187532 0 261112 0 0 0 0 2109392551 7658534 0 0 0 0 0 0\n";
    const FLOWS: &str = "b8:88:80:14:ef:9b 192.168.110.118 110.43.39.214 22079 32100 UDP 0 0-0-0-0 71 180 5 376 5 208 1\nb8:88:80:14:ef:9b 192.168.110.118 42.157.165.215 29135 32100 UDP 0 0-0-0-0 131 180 5 376 5 208 1\naa:bb:cc:dd:ee:ff 2001:db8::1 2001:db8::2 1 2 UDP 0 0 1 1 1 1 1 1 1\n";

    #[test]
    fn cpu_percent_uses_delta_between_samples() {
        let first = parse_local_cpu_percent(STAT_A, 0, 0).expect("first sample");
        assert_eq!(first.0, 0.0);
        let second = parse_local_cpu_percent(STAT_B, first.1, first.2).expect("second sample");
        assert!(
            (second.0 - 50.0).abs() < 0.01,
            "delta busy 500 / delta total 1000 = 50%"
        );
    }

    #[test]
    fn memory_percent_uses_available_not_free() {
        let percent = parse_local_memory_percent(MEMINFO).expect("meminfo");
        assert!((percent - 66.95).abs() < 0.05);
    }

    #[test]
    fn uptime_and_temperature_parse_real_shapes() {
        assert_eq!(
            parse_local_uptime_seconds("1308261.73 2374364.70\n"),
            Some(1308261)
        );
        assert!((parse_local_temperature_c("71800\n").expect("temp") - 71.8).abs() < 0.001);
    }

    #[test]
    fn wan_counters_skip_dead_and_tunnel_interfaces() {
        let (iface, rx, tx) = parse_wan_counters(DEV).expect("br-wan");
        assert_eq!(iface, "br-wan");
        assert_eq!(rx, 1321998294);
        assert_eq!(tx, 2109392551);
    }

    #[test]
    fn connection_counts_split_v4_and_v6_flows() {
        assert_eq!(parse_local_connection_counts(FLOWS), (2, 1));
    }

    #[test]
    fn conntrack_ipv6_count_uses_real_kernel_tuple_shape() {
        let raw = "ipv4 2 tcp 6 100 src=192.0.2.1 dst=192.0.2.2\nipv6 47 tcp 6 100 src=2001:db8::1 dst=2001:db8::2\nipv6 47 udp 17 30 src=2001:db8::3 dst=2001:db8::4\n";
        assert_eq!(parse_local_ipv6_connection_count(raw), Some(2));
        assert_eq!(parse_local_ipv6_connection_count(""), None);
    }
}
