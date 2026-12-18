// SPDX-License-Identifier: GPL-3.0-or-later
//! M0 Tauri spike: a minimal Tauri 2 app with a system tray icon.
//!
//! It deliberately exposes no custom commands, no shell/filesystem/network
//! plugins, and no remote content.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use tauri::{Manager, tray::TrayIconBuilder};

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let icon = app
                .default_window_icon()
                .cloned()
                .ok_or_else(|| std::io::Error::other("missing default window icon"))?;
            TrayIconBuilder::new()
                .icon(icon)
                .tooltip("Safeky Spike")
                .build(app)?;
            // Keep the main window accessible from the tray/menu on all platforms.
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_title("Safeky Tauri Spike");
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Safeky Tauri spike");
}
