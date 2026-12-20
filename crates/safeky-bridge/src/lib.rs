// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared protocol and transport helpers for the Safeky Desktop bridge.
//!
//! A Chrome/Firefox extension talks to the `safeky-native-host` binary via
//! browser Native Messaging (stdin/stdout frames with a 4-byte native-endian
//! length prefix followed by JSON). The host forwards authenticated requests
//! to the running desktop app over a local named pipe (Windows) or Unix domain
//! socket (macOS/Linux). No TCP/localhost port is opened.

use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const BRIDGE_HOST_NAME: &str = "org.safeky.desktop.bridge";
pub const BRIDGE_PIPE_NAME: &str = r"\\.\pipe\safeky-broker";
pub const BRIDGE_SOCKET_FILE: &str = "broker.sock";
pub const BRIDGE_TOKEN_FILE: &str = "broker.token";
pub const MAX_NATIVE_MESSAGE_BYTES: usize = 1024 * 1024;
/// macOS App Group shared with the native credential-provider extension.
pub const MACOS_APP_GROUP: &str = "group.org.safeky.desktop";

/// Methods the Native Messaging host may forward to the desktop broker. The
/// passkey methods are used by the native OS providers and prepare the
/// extension's passkey delegation path.
pub const BRIDGE_METHODS: &[&str] = &[
    "status",
    "sync_now",
    "lock",
    "passkey_status",
    "passkeys_list",
    "passkey_create",
    "passkey_get",
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct BridgeRequest {
    pub token: String,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct BridgeResponse {
    pub ok: bool,
    #[serde(default)]
    pub data: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl BridgeResponse {
    pub fn ok(data: Value) -> Self {
        Self {
            ok: true,
            data,
            error: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: Value::Null,
            error: Some(message.into()),
        }
    }
}

/// App data directory used by the Tauri desktop app (`org.safeky.desktop`).
/// `SAFEKY_DATA_DIR` overrides it for development/tests.
pub fn default_data_dir() -> PathBuf {
    if let Ok(dir) = env::var("SAFEKY_DATA_DIR")
        && !dir.trim().is_empty()
    {
        return PathBuf::from(dir);
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = env::var("APPDATA") {
            return PathBuf::from(appdata).join("org.safeky.desktop");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = env::var("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("org.safeky.desktop");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("org.safeky.desktop");
        }
        if let Ok(home) = env::var("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("org.safeky.desktop");
        }
    }
    PathBuf::from("safeky-desktop-data")
}

pub fn token_path(data_dir: &Path) -> PathBuf {
    data_dir.join(BRIDGE_TOKEN_FILE)
}

#[cfg(unix)]
pub fn socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join(BRIDGE_SOCKET_FILE)
}

/// Shared App Group directory on macOS (`~/Library/Group Containers/...`).
/// The desktop broker mirrors its token and Unix socket there so the sandboxed
/// credential-provider extension can reach the authenticated broker.
pub fn macos_group_dir() -> Option<PathBuf> {
    let home = env::var("HOME").ok()?;
    if home.trim().is_empty() {
        return None;
    }
    Some(
        PathBuf::from(home)
            .join("Library")
            .join("Group Containers")
            .join(MACOS_APP_GROUP),
    )
}

/// Run a blocking broker request using the shared token file. Used by native
/// passkey providers and available for small synchronous clients.
pub fn call_blocking(data_dir: &Path, method: &str, params: Value) -> Result<Value, String> {
    let token = fs::read_to_string(token_path(data_dir))
        .map_err(|_| "Desktop-Bridge nicht bereit: broker.token fehlt".to_owned())?
        .trim()
        .to_owned();
    if token.is_empty() {
        return Err("Desktop-Bridge nicht bereit: leerer Broker-Token".to_owned());
    }
    let request = BridgeRequest {
        token,
        method: method.to_owned(),
        params,
    };
    let response = exchange_blocking(data_dir, &request)
        .map_err(|err| format!("Desktop-App nicht erreichbar: {err}"))?;
    if response.ok {
        Ok(response.data)
    } else {
        Err(response
            .error
            .unwrap_or_else(|| "Desktop-Bridge meldet einen Fehler".to_owned()))
    }
}

/// Blocking authenticated request/response exchange over the local named pipe
/// or Unix socket. No TCP port is involved.
pub fn exchange_blocking(data_dir: &Path, request: &BridgeRequest) -> io::Result<BridgeResponse> {
    let line = serde_json::to_string(request)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

    #[cfg(windows)]
    let mut stream = {
        let _ = data_dir;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(BRIDGE_PIPE_NAME)?
    };
    #[cfg(unix)]
    let mut stream = std::os::unix::net::UnixStream::connect(socket_path(data_dir))?;

    stream.write_all(line.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    let mut reader = io::BufReader::new(stream);
    let mut response_line = String::new();
    if reader.read_line(&mut response_line)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "leere Broker-Antwort",
        ));
    }
    serde_json::from_str(response_line.trim())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

/// Read one Native Messaging frame. Returns `Ok(None)` on clean EOF before the
/// length prefix; truncated frames or oversized messages are errors.
pub fn read_native_message<R: Read>(reader: &mut R) -> io::Result<Option<Value>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = u32::from_ne_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native message length out of range",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let value = serde_json::from_slice(&payload)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok(Some(value))
}

pub fn write_native_message<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    let payload =
        serde_json::to_vec(value).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if payload.is_empty() || payload.len() > MAX_NATIVE_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native response too large",
        ));
    }
    writer.write_all(&(payload.len() as u32).to_ne_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_message_roundtrip_and_limits() {
        let value = serde_json::json!({"id": 1, "method": "ping", "ok": true});
        let mut buffer = Vec::new();
        write_native_message(&mut buffer, &value).unwrap();
        let mut cursor = io::Cursor::new(buffer);
        let decoded = read_native_message(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, value);
        assert!(read_native_message(&mut cursor).unwrap().is_none());

        let mut oversized = io::Cursor::new(
            ((MAX_NATIVE_MESSAGE_BYTES as u32) + 1)
                .to_ne_bytes()
                .to_vec(),
        );
        assert!(read_native_message(&mut oversized).is_err());
        let mut truncated = io::Cursor::new(vec![10, 0, 0, 0, b'{']);
        assert!(read_native_message(&mut truncated).is_err());
        let mut zero = io::Cursor::new(vec![0, 0, 0, 0]);
        assert!(read_native_message(&mut zero).is_err());
    }

    #[test]
    fn constant_time_equality() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn bridge_response_serialization() {
        let ok = BridgeResponse::ok(serde_json::json!({"unlocked": true}));
        let json = serde_json::to_string(&ok).unwrap();
        assert!(json.contains("\"ok\":true"));
        assert!(!json.contains("error"));
        let err = BridgeResponse::err("boom");
        let json = serde_json::to_string(&err).unwrap();
        assert!(json.contains("\"ok\":false"));
        assert!(json.contains("\"error\":\"boom\""));
    }

    #[test]
    fn default_paths_are_under_data_dir() {
        let dir = Path::new("some-data-dir");
        assert_eq!(token_path(dir), dir.join(BRIDGE_TOKEN_FILE));
        #[cfg(unix)]
        assert_eq!(socket_path(dir), dir.join(BRIDGE_SOCKET_FILE));
    }

    #[test]
    fn allowed_methods_cover_extension_and_passkey_bridge() {
        for method in [
            "status",
            "sync_now",
            "lock",
            "passkey_status",
            "passkeys_list",
            "passkey_create",
            "passkey_get",
        ] {
            assert!(BRIDGE_METHODS.contains(&method), "missing {method}");
        }
        assert!(!BRIDGE_METHODS.contains(&"shell"));
    }
}
