// SPDX-License-Identifier: GPL-3.0-or-later
//! Browser Native Messaging host that forwards extension requests to the
//! running Safeky desktop app over the authenticated local broker.

use std::fs;
use std::io;
use std::process::ExitCode;

#[cfg(windows)]
use safeky_bridge::BRIDGE_PIPE_NAME;
use safeky_bridge::{
    BRIDGE_METHODS, BridgeRequest, BridgeResponse, default_data_dir, read_native_message,
    token_path, write_native_message,
};
use serde_json::{Value, json};

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("safeky-native-host: runtime error: {err}");
            return ExitCode::from(1);
        }
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    loop {
        let message = match read_native_message(&mut input) {
            Ok(Some(message)) => message,
            Ok(None) => break,
            Err(err) => {
                eprintln!("safeky-native-host: invalid message: {err}");
                break;
            }
        };
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        let response = match handle_message(&runtime, &message) {
            Ok(data) => json!({"id": id, "ok": true, "data": data}),
            Err(error) => json!({"id": id, "ok": false, "error": error}),
        };
        if let Err(err) = write_native_message(&mut output, &response) {
            eprintln!("safeky-native-host: write error: {err}");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn handle_message(runtime: &tokio::runtime::Runtime, message: &Value) -> Result<Value, String> {
    let method = message
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| "Bridge-Anfrage ohne Methode".to_owned())?;
    if method == "ping" {
        return Ok(json!({
            "host": "safeky-native-host",
            "version": env!("CARGO_PKG_VERSION"),
        }));
    }
    if !BRIDGE_METHODS.contains(&method) {
        return Err(format!("Nicht unterstützte Bridge-Methode: {method}"));
    }
    let data_dir = default_data_dir();
    let token_file = token_path(&data_dir);
    let token = fs::read_to_string(&token_file)
        .map_err(|_| {
            "Desktop-Bridge nicht bereit: broker.token fehlt. Ist die Safeky-Desktop-App gestartet?"
                .to_owned()
        })?
        .trim()
        .to_owned();
    if token.is_empty() {
        return Err("Desktop-Bridge nicht bereit: leerer Broker-Token".to_owned());
    }
    let request = BridgeRequest {
        token,
        method: method.to_owned(),
        params: message.get("params").cloned().unwrap_or(Value::Null),
    };
    let response = runtime
        .block_on(exchange_with_desktop(&request))
        .map_err(|err| format!("Desktop-App nicht erreichbar: {err}"))?;
    if response.ok {
        Ok(response.data)
    } else {
        Err(response
            .error
            .unwrap_or_else(|| "Desktop-Bridge meldet einen Fehler".to_owned()))
    }
}

async fn exchange_with_desktop(request: &BridgeRequest) -> io::Result<BridgeResponse> {
    let line = serde_json::to_string(request)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

    #[cfg(windows)]
    let stream = {
        use tokio::net::windows::named_pipe::ClientOptions;
        ClientOptions::new().open(BRIDGE_PIPE_NAME)?
    };
    #[cfg(unix)]
    let stream = {
        let path = safeky_bridge::socket_path(&default_data_dir());
        tokio::net::UnixStream::connect(path).await?
    };

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let (read_half, mut write_half) = tokio::io::split(stream);
    write_half.write_all(line.as_bytes()).await?;
    write_half.write_all(b"\n").await?;
    write_half.flush().await?;
    let mut reader = BufReader::new(read_half);
    let mut response_line = String::new();
    if reader.read_line(&mut response_line).await? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "leere Broker-Antwort",
        ));
    }
    serde_json::from_str(response_line.trim())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}
