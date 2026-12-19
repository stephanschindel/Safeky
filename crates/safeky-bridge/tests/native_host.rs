// SPDX-License-Identifier: GPL-3.0-or-later
//! End-to-end test of the native messaging host binary against a fake local
//! broker implementing the bridge protocol.

use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use std::path::PathBuf;

use safeky_bridge::{
    BridgeRequest, BridgeResponse, read_native_message, token_path, write_native_message,
};
use serde_json::{Value, json};

fn unique_data_dir() -> std::path::PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("safeky-bridge-test-{}-{nonce}", std::process::id()))
}

#[test]
fn native_host_forwards_authenticated_request_to_broker() {
    let data_dir = unique_data_dir();
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::write(token_path(&data_dir), "test-bridge-token").unwrap();

    let broker_token = "test-bridge-token".to_owned();
    let broker_data_dir = data_dir.clone();
    let broker = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(run_fake_broker(broker_token, broker_data_dir))
    });

    // Give the fake broker a moment to create its endpoint.
    std::thread::sleep(std::time::Duration::from_millis(250));

    let mut child = Command::new(env!("CARGO_BIN_EXE_safeky-native-host"))
        .env("SAFEKY_DATA_DIR", &data_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        write_native_message(stdin, &json!({"id": 7, "method": "status", "params": null})).unwrap();
    }
    let response = read_native_message(child.stdout.as_mut().unwrap())
        .unwrap()
        .expect("host response");
    assert_eq!(response["id"], 7);
    assert_eq!(response["ok"], true);
    assert_eq!(response["data"]["unlocked"], true);
    assert_eq!(response["data"]["items_count"], 2);

    drop(child.stdin.take());
    let status = child.wait().unwrap();
    assert!(status.success());

    let broker_result = broker.join().unwrap();
    assert_eq!(broker_result.request.token, "test-bridge-token");
    assert_eq!(broker_result.request.method, "status");

    let _ = std::fs::remove_dir_all(&data_dir);
}

struct BrokerCapture {
    request: BridgeRequest,
}

async fn run_fake_broker(expected_token: String, data_dir: PathBuf) -> BrokerCapture {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[cfg(windows)]
    let stream = {
        use tokio::net::windows::named_pipe::ServerOptions;
        let _ = &data_dir;
        let server = ServerOptions::new()
            .create(safeky_bridge::BRIDGE_PIPE_NAME)
            .unwrap();
        server.connect().await.unwrap();
        server
    };
    #[cfg(unix)]
    let stream = {
        let path = safeky_bridge::socket_path(&data_dir);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        stream
    };
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let request: BridgeRequest = serde_json::from_str(line.trim()).unwrap();
    let response = if request.token == expected_token && request.method == "status" {
        BridgeResponse::ok(json!({
            "unlocked": true,
            "vault_exists": true,
            "vault_name": "Test",
            "items_count": 2,
            "conflicts_count": 0,
            "devices_count": 1,
            "peers_count": 0,
            "syncing": false
        }))
    } else {
        BridgeResponse::err("unauthorized")
    };
    let payload: Value = serde_json::to_value(&response).unwrap();
    let line = format!("{payload}\n");
    write_half.write_all(line.as_bytes()).await.unwrap();
    write_half.flush().await.unwrap();
    BrokerCapture { request }
}
