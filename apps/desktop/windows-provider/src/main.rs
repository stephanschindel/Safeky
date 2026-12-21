// SPDX-License-Identifier: GPL-3.0-or-later
//! Safeky Windows WebAuthn passkey provider (`IPluginAuthenticator` COM
//! server). The provider performs Windows Hello user verification, talks to
//! the running desktop app over the authenticated local broker and keeps all
//! passkey private keys inside the encrypted Safeky vault.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod com;
mod provider;
mod win;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let action = args.first().map(String::as_str).unwrap_or("");
    let result = match action {
        "-PluginActivated" | "-Embedding" | "--com-server" => com::run_com_server(),
        "--register" => provider::register_plugin(),
        "--register-dev" => provider::register_dev_com_server()
            .and_then(|_| provider::register_plugin()),
        "--unregister" => provider::unregister_plugin(),
        "--sync-credentials" => provider::sync_credentials_metadata(),
        "" => {
            eprintln!(
                "Safeky Passkey Provider\n  --register | --register-dev | --unregister | --sync-credentials"
            );
            return ExitCode::from(2);
        }
        other => {
            eprintln!("Unbekanntes Argument: {other}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => {
            provider::log_provider(&format!("{action}: ok"));
            ExitCode::SUCCESS
        }
        Err(err) => {
            provider::log_provider(&format!("{action}: failed: {err}"));
            eprintln!("safeky-passkey-provider: {err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clsid_is_stable() {
        assert_eq!(
            win::SAFEKY_PASSKEY_CLSID.to_registry_string(),
            "{b0f6a2e8-3c5d-4a97-9e1f-6d4b8c2a7f10}"
        );
        assert_eq!(win::SAFEKY_PASSKEY_CLSID.as_bytes().len(), 16);
    }
}
