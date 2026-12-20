// SPDX-License-Identifier: GPL-3.0-or-later
//! Authenticated local IPC broker for the browser-extension Native Messaging
//! host. Uses a named pipe on Windows and a user-private Unix socket on
//! macOS/Linux; never opens a TCP port.

use std::fs;
use std::path::Path;

use safeky_bridge::{BridgeRequest, BridgeResponse, constant_time_eq, token_path};
#[cfg(windows)]
use safeky_bridge::BRIDGE_PIPE_NAME;
#[cfg(unix)]
use safeky_bridge::socket_path;
use serde_json::{json, Value};
use tauri::{AppHandle, Manager};

use crate::backend::{
    AppPaths, AppState, AppStatus, PasskeyCreateInput, PasskeyGetInput,
};

pub fn start_broker(app: AppHandle) -> Result<(), String> {
    let paths: AppPaths = app.state::<AppState>().paths.clone();
    let token_bytes = safeky_crypto::random_array::<32>().map_err(|err| format!("RNG: {err}"))?;
    let token = crate::backend::hex_encode(&token_bytes);
    let token_file = token_path(&paths.data_dir);
    fs::write(&token_file, token.as_bytes())
        .map_err(|err| format!("Broker-Token schreiben: {err}"))?;
    restrict_broker_file(&paths.data_dir, &token_file)?;
    #[cfg(target_os = "macos")]
    if let Some(group_dir) = safeky_bridge::macos_group_dir() {
        fs::create_dir_all(&group_dir)
            .map_err(|err| format!("App-Group-Verzeichnis {}: {err}", group_dir.display()))?;
        let group_token_file = token_path(&group_dir);
        fs::write(&group_token_file, token.as_bytes())
            .map_err(|err| format!("App-Group-Broker-Token schreiben: {err}"))?;
        restrict_broker_file(&group_dir, &group_token_file)?;
        let app_for_group = app.clone();
        let token_for_group = token.clone();
        tauri::async_runtime::spawn(async move {
            if let Err(err) =
                run_unix_listener(app_for_group, token_for_group, group_dir).await
            {
                eprintln!("Desktop-Bridge (App Group) beendet: {err}");
            }
        });
    }
    let app_for_task = app.clone();
    tauri::async_runtime::spawn(async move {
        let result = run_server(app_for_task, token).await;
        if let Err(err) = result {
            eprintln!("Desktop-Bridge beendet: {err}");
        }
    });
    Ok(())
}

fn restrict_broker_file(data_dir: &Path, path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700));
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("{}: {err}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (data_dir, path);
    Ok(())
}

fn status_payload(status: &AppStatus) -> Value {
    json!({
        "unlocked": status.unlocked,
        "vault_exists": status.vault_exists,
        "vault_name": status.vault_name,
        "items_count": status.items_count,
        "conflicts_count": status.conflicts_count,
        "devices_count": status.devices.len(),
        "peers_count": status.peers.len(),
        "syncing": status.syncing,
        "last_sync": status.last_sync,
    })
}

async fn dispatch(
    app: &AppHandle,
    request: BridgeRequest,
    expected_token: &str,
) -> BridgeResponse {
    if !constant_time_eq(request.token.as_bytes(), expected_token.as_bytes()) {
        return BridgeResponse::err("unauthorized");
    }
    match request.method.as_str() {
        "ping" => BridgeResponse::ok(json!({
            "host": "safeky-desktop",
            "version": env!("CARGO_PKG_VERSION"),
        })),
        "status" => {
            let state = app.state::<AppState>();
            match state.build_status().await {
                Ok(status) => BridgeResponse::ok(status_payload(&status)),
                Err(err) => BridgeResponse::err(err),
            }
        }
        "sync_now" => {
            let state = app.state::<AppState>();
            match state.sync_now().await {
                Ok(status) => BridgeResponse::ok(status_payload(&status)),
                Err(err) => BridgeResponse::err(err),
            }
        }
        "lock" => {
            let state = app.state::<AppState>();
            match state.lock_session().await {
                Ok(status) => BridgeResponse::ok(status_payload(&status)),
                Err(err) => BridgeResponse::err(err),
            }
        }
        "passkey_status" => {
            let state = app.state::<AppState>();
            match state.passkey_status().await {
                Ok(status) => match serde_json::to_value(status) {
                    Ok(value) => BridgeResponse::ok(value),
                    Err(_) => BridgeResponse::err("serialization error"),
                },
                Err(err) => BridgeResponse::err(err),
            }
        }
        "passkeys_list" => {
            let rp_id = match optional_str(&request.params, "rp_id") {
                Ok(value) => value,
                Err(err) => return BridgeResponse::err(err),
            };
            let state = app.state::<AppState>();
            match state.list_passkeys(rp_id.as_deref()).await {
                Ok(passkeys) => match serde_json::to_value(passkeys) {
                    Ok(value) => BridgeResponse::ok(json!({ "passkeys": value })),
                    Err(_) => BridgeResponse::err("serialization error"),
                },
                Err(err) => BridgeResponse::err(err),
            }
        }
        "passkey_create" => {
            let input = match parse_passkey_create(&request.params) {
                Ok(input) => input,
                Err(err) => return BridgeResponse::err(err),
            };
            let state = app.state::<AppState>();
            match state.passkey_create(input).await {
                Ok(output) => match serde_json::to_value(output) {
                    Ok(value) => BridgeResponse::ok(value),
                    Err(_) => BridgeResponse::err("serialization error"),
                },
                Err(err) => BridgeResponse::err(err),
            }
        }
        "passkey_get" => {
            let input = match parse_passkey_get(&request.params) {
                Ok(input) => input,
                Err(err) => return BridgeResponse::err(err),
            };
            let state = app.state::<AppState>();
            match state.passkey_get(input).await {
                Ok(output) => match serde_json::to_value(output) {
                    Ok(value) => BridgeResponse::ok(value),
                    Err(_) => BridgeResponse::err("serialization error"),
                },
                Err(err) => BridgeResponse::err(err),
            }
        }
        other => BridgeResponse::err(format!("unknown bridge method: {other}")),
    }
}

fn required_str(params: &Value, key: &str) -> Result<String, String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("invalid_passkey_request: missing {key}"))
}

fn optional_str(params: &Value, key: &str) -> Result<Option<String>, String> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if value.trim().is_empty() => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(format!("invalid_passkey_request: {key} must be a string")),
    }
}

fn required_bool(params: &Value, key: &str) -> Result<bool, String> {
    params
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("invalid_passkey_request: missing {key}"))
}

fn decode_hex(value: &Value, field: &str) -> Result<Vec<u8>, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("invalid_passkey_request: {field} must be a hex string"))?;
    safeky_passkey::hex_decode(text)
        .map_err(|err| format!("invalid_passkey_request: {field}: {err}"))
}

fn required_hex_bytes(params: &Value, key: &str) -> Result<Vec<u8>, String> {
    let value = params
        .get(key)
        .ok_or_else(|| format!("invalid_passkey_request: missing {key}"))?;
    decode_hex(value, key)
}

fn required_hash32(params: &Value, key: &str) -> Result<[u8; 32], String> {
    let bytes = required_hex_bytes(params, key)?;
    bytes
        .try_into()
        .map_err(|_| format!("invalid_passkey_request: {key} must be 32 bytes"))
}

fn optional_hex_array(params: &Value, key: &str) -> Result<Vec<Vec<u8>>, String> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            if items.len() > 256 {
                return Err(format!("invalid_passkey_request: too many {key} entries"));
            }
            items
                .iter()
                .map(|item| decode_hex(item, key))
                .collect()
        }
        Some(_) => Err(format!("invalid_passkey_request: {key} must be an array")),
    }
}

fn parse_passkey_create(params: &Value) -> Result<PasskeyCreateInput, String> {
    Ok(PasskeyCreateInput {
        origin: optional_str(params, "origin")?,
        rp_id: required_str(params, "rp_id")?,
        rp_name: optional_str(params, "rp_name")?,
        user_handle: required_hex_bytes(params, "user_handle")?,
        username: optional_str(params, "username")?.unwrap_or_default(),
        user_display_name: optional_str(params, "user_display_name")?,
        client_data_hash: required_hash32(params, "client_data_hash")?,
        exclude_credentials: optional_hex_array(params, "exclude_credentials")?,
        user_verified: required_bool(params, "user_verified")?,
    })
}

fn parse_passkey_get(params: &Value) -> Result<PasskeyGetInput, String> {
    Ok(PasskeyGetInput {
        origin: optional_str(params, "origin")?,
        rp_id: required_str(params, "rp_id")?,
        client_data_hash: required_hash32(params, "client_data_hash")?,
        allow_credentials: optional_hex_array(params, "allow_credentials")?,
        user_verified: required_bool(params, "user_verified")?,
    })
}

async fn serve_connection<S>(stream: S, app: AppHandle, token: String)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half.take(65_537));
    let mut line = String::new();
    let read = match reader.read_line(&mut line).await {
        Ok(read) => read,
        Err(_) => return,
    };
    let response = if read == 0 || read > 65_536 {
        BridgeResponse::err("invalid bridge request size")
    } else {
        match serde_json::from_str::<BridgeRequest>(line.trim()) {
            Ok(request) => dispatch(&app, request, &token).await,
            Err(_) => BridgeResponse::err("invalid bridge request"),
        }
    };
    let Ok(payload) = serde_json::to_string(&response) else {
        return;
    };
    let _ = write_half.write_all(payload.as_bytes()).await;
    let _ = write_half.write_all(b"\n").await;
    let _ = write_half.flush().await;
}

#[cfg(windows)]
async fn run_server(app: AppHandle, token: String) -> std::io::Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;
    loop {
        let server = match ServerOptions::new().create(BRIDGE_PIPE_NAME) {
            Ok(server) => server,
            Err(err) => {
                eprintln!("Desktop-Bridge: Pipe konnte nicht erstellt werden: {err}");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
        };
        match server.connect().await {
            Ok(()) => {
                let app = app.clone();
                let token = token.clone();
                tokio::spawn(async move {
                    serve_connection(server, app, token).await;
                });
            }
            Err(err) => {
                eprintln!("Desktop-Bridge: Verbindung fehlgeschlagen: {err}");
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
}

#[cfg(unix)]
async fn run_server(app: AppHandle, token: String) -> std::io::Result<()> {
    let data_dir = app.state::<AppState>().paths.data_dir.clone();
    run_unix_listener(app, token, data_dir).await
}

#[cfg(unix)]
async fn run_unix_listener(
    app: AppHandle,
    token: String,
    socket_dir: std::path::PathBuf,
) -> std::io::Result<()> {
    let path = socket_path(&socket_dir);
    let _ = fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path)?;
    restrict_broker_file(&socket_dir, &path).map_err(std::io::Error::other)?;
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let app = app.clone();
                let token = token.clone();
                tokio::spawn(async move {
                    serve_connection(stream, app, token).await;
                });
            }
            Err(err) => {
                eprintln!("Desktop-Bridge: accept fehlgeschlagen: {err}");
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_payload_contains_expected_fields_without_paths() {
        let status = AppStatus {
            version: "test".into(),
            vault_exists: true,
            unlocked: true,
            syncing: false,
            invite_active: false,
            join_active: false,
            vault_name: Some("Test".into()),
            vault_id: None,
            vault_path: "C:/secret/vault.safeky".into(),
            db_path: "C:/secret/sync.db".into(),
            epoch: None,
            device_id: None,
            device_name: "Device".into(),
            transport_endpoint_id: String::new(),
            items_count: 3,
            conflicts_count: 1,
            devices: Vec::new(),
            peers: Vec::new(),
            relays: Vec::new(),
            sync_interval_secs: 60,
            auto_lock_minutes: 15,
            last_sync: None,
        };
        let payload = status_payload(&status);
        assert_eq!(payload["unlocked"], true);
        assert_eq!(payload["items_count"], 3);
        assert_eq!(payload["conflicts_count"], 1);
        assert!(payload.get("vault_path").is_none());
        assert!(!payload.to_string().contains("secret"));
    }
}
