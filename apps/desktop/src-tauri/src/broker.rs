// SPDX-License-Identifier: GPL-3.0-or-later
//! Authenticated local IPC broker for the browser-extension Native Messaging
//! host. Uses a named pipe on Windows and a user-private Unix socket on
//! macOS/Linux; never opens a TCP port.

use std::fs;
use std::path::PathBuf;

use safeky_bridge::{BridgeRequest, BridgeResponse, constant_time_eq, token_path};
#[cfg(windows)]
use safeky_bridge::BRIDGE_PIPE_NAME;
#[cfg(unix)]
use safeky_bridge::socket_path;
use serde_json::{json, Value};
use tauri::{AppHandle, Manager};

use crate::backend::{AppPaths, AppState, AppStatus};

pub fn start_broker(app: AppHandle) -> Result<(), String> {
    let paths: AppPaths = app.state::<AppState>().paths.clone();
    let token_bytes = safeky_crypto::random_array::<32>().map_err(|err| format!("RNG: {err}"))?;
    let token = crate::backend::hex_encode(&token_bytes);
    let token_file = token_path(&paths.data_dir);
    fs::write(&token_file, token.as_bytes())
        .map_err(|err| format!("Broker-Token schreiben: {err}"))?;
    restrict_broker_file(&paths.data_dir, &token_file)?;
    let app_for_task = app.clone();
    tauri::async_runtime::spawn(async move {
        let result = run_server(app_for_task, token).await;
        if let Err(err) = result {
            eprintln!("Desktop-Bridge beendet: {err}");
        }
    });
    Ok(())
}

fn restrict_broker_file(data_dir: &PathBuf, path: &PathBuf) -> Result<(), String> {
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
        other => BridgeResponse::err(format!("unknown bridge method: {other}")),
    }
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
    let path = socket_path(&data_dir);
    let _ = fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path)?;
    restrict_broker_file(&data_dir, &path).map_err(std::io::Error::other)?;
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
