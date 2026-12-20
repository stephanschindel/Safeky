// SPDX-License-Identifier: GPL-3.0-or-later
//! Safeky desktop app (Tauri 2) with vault UI, pairing, sync and tray agent.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backend;
mod broker;

use std::sync::atomic::Ordering;
use std::time::Duration;

use zeroize::Zeroizing;

use backend::{
    AppPaths, AppState, AppStatus, BackupInfo, BackupPreview, ConflictSummary, CreateVaultResult,
    ExportSummary, FolderInfo, ImportPreview, ImportSummary, ItemDetail, ItemSummary,
    JoinFinishResult, JoinStartView, MergeResult, PairingStateView, TotpView,
};
use tauri::{
    AppHandle, Emitter, Manager, State, WindowEvent,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Best-effort companion process for the Windows MSIX/COM passkey provider.
#[cfg(windows)]
fn spawn_passkey_provider(arg: &'static str) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let provider = exe.with_file_name("safeky-passkey-provider.exe");
    if !provider.is_file() {
        return;
    }
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::thread::spawn(move || {
        let _ = std::process::Command::new(provider)
            .arg(arg)
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    });
}

#[cfg(not(windows))]
fn spawn_passkey_provider(_arg: &'static str) {}

async fn update_tray_and_emit(app: &AppHandle) {
    let state = app.state::<AppState>();
    if let Ok(status) = state.build_status().await {
        let tooltip = if !status.unlocked {
            "Safeky – gesperrt".to_owned()
        } else if let Some(last) = &status.last_sync {
            if last.ok {
                "Safeky – entsperrt – zuletzt synchronisiert".to_owned()
            } else {
                "Safeky – entsperrt – letzter Sync fehlgeschlagen".to_owned()
            }
        } else {
            "Safeky – entsperrt".to_owned()
        };
        if let Some(tray) = app.tray_by_id("main-tray") {
            let _ = tray.set_tooltip(Some(tooltip));
        }
        let _ = app.emit("state-changed", &status);
    }
}

async fn run_sync_from_tray(app: AppHandle) {
    let state = app.state::<AppState>();
    let result = state.sync_now().await;
    if let Ok(status) = state.build_status().await {
        let payload = serde_json::json!({
            "ok": result.is_ok(),
            "error": result.as_ref().err().cloned().unwrap_or_default(),
            "last_sync": status.last_sync,
        });
        let _ = app.emit("sync-finished", payload);
    }
    update_tray_and_emit(&app).await;
}

async fn run_lock_from_tray(app: AppHandle) {
    let state = app.state::<AppState>();
    let _ = state.lock_session().await;
    update_tray_and_emit(&app).await;
}

async fn background_sync_loop(app: AppHandle) {
    let mut last_auto = tokio::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(10)).await;
        let state = app.state::<AppState>();
        let settings = match backend::load_settings(&state.paths) {
            Ok(settings) => settings,
            Err(_) => continue,
        };
        let session_active = {
            let inner = state.inner.lock().await;
            inner.session.is_some()
        };
        if session_active && settings.auto_lock_minutes > 0 {
            let idle = state
                .last_activity
                .lock()
                .map(|last| last.elapsed())
                .unwrap_or(Duration::ZERO);
            if idle >= Duration::from_secs(settings.auto_lock_minutes.saturating_mul(60)) {
                let _ = state.lock_session().await;
                update_tray_and_emit(&app).await;
                last_auto = tokio::time::Instant::now();
                continue;
            }
        }
        if settings.sync_interval_secs == 0 {
            last_auto = tokio::time::Instant::now();
            continue;
        }
        if last_auto.elapsed() < Duration::from_secs(settings.sync_interval_secs.max(15)) {
            continue;
        }
        last_auto = tokio::time::Instant::now();
        if settings.peers.is_empty() {
            continue;
        }
        let ready = {
            let inner = state.inner.lock().await;
            inner.invite.is_none() && inner.join.is_none() && inner.session.is_some()
        };
        if !ready || state.sync_busy.load(Ordering::SeqCst) {
            continue;
        }
        let _ = state.sync_now().await;
        update_tray_and_emit(&app).await;
    }
}

// ---------------------------------------------------------------------------
// Tauri commands
// ---------------------------------------------------------------------------

#[tauri::command]
async fn get_status(state: State<'_, AppState>) -> Result<AppStatus, String> {
    state.build_status().await
}

#[tauri::command]
async fn create_vault(
    state: State<'_, AppState>,
    passphrase: String,
    vault_name: String,
    device_name: String,
) -> Result<CreateVaultResult, String> {
    let passphrase = Zeroizing::new(passphrase);
    let result = state
        .create_vault(&passphrase, &vault_name, &device_name)
        .await;
    if result.is_ok() {
        spawn_passkey_provider("--sync-credentials");
    }
    result
}

#[tauri::command]
async fn unlock_vault(state: State<'_, AppState>, passphrase: String) -> Result<AppStatus, String> {
    let passphrase = Zeroizing::new(passphrase);
    let result = state.unlock_vault(&passphrase).await;
    if result.is_ok() {
        spawn_passkey_provider("--sync-credentials");
    }
    result
}

#[tauri::command]
async fn lock_vault(state: State<'_, AppState>) -> Result<AppStatus, String> {
    state.lock_session().await
}

#[tauri::command]
async fn list_items(state: State<'_, AppState>) -> Result<Vec<ItemSummary>, String> {
    state.list_items().await
}

#[tauri::command]
async fn get_item(state: State<'_, AppState>, id: String) -> Result<ItemDetail, String> {
    state.get_item(&id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn add_login(
    state: State<'_, AppState>,
    title: String,
    username: String,
    password: String,
    url: String,
    notes: String,
    totp_input: String,
    folder_id: String,
) -> Result<ItemDetail, String> {
    let password = Zeroizing::new(password);
    state
        .add_login(
            &title,
            &username,
            &password,
            &url,
            &notes,
            &totp_input,
            &folder_id,
        )
        .await
}

#[tauri::command]
async fn add_note(
    state: State<'_, AppState>,
    title: String,
    notes: String,
    folder_id: String,
) -> Result<ItemDetail, String> {
    state.add_note(&title, &notes, &folder_id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_login(
    state: State<'_, AppState>,
    id: String,
    title: String,
    username: String,
    password: String,
    url: String,
    notes: String,
    totp_input: String,
    folder_id: String,
) -> Result<ItemDetail, String> {
    let password = Zeroizing::new(password);
    state
        .update_login(
            &id,
            &title,
            &username,
            &password,
            &url,
            &notes,
            &totp_input,
            &folder_id,
        )
        .await
}

#[tauri::command]
async fn update_note(
    state: State<'_, AppState>,
    id: String,
    title: String,
    notes: String,
    folder_id: String,
) -> Result<ItemDetail, String> {
    state.update_note(&id, &title, &notes, &folder_id).await
}

#[tauri::command]
async fn list_folders(state: State<'_, AppState>) -> Result<Vec<FolderInfo>, String> {
    state.list_folders().await
}

#[tauri::command]
async fn add_folder(
    state: State<'_, AppState>,
    name: String,
    parent_id: String,
) -> Result<FolderInfo, String> {
    state.add_folder(&name, &parent_id).await
}

#[tauri::command]
async fn update_folder(
    state: State<'_, AppState>,
    id: String,
    name: String,
    parent_id: String,
) -> Result<FolderInfo, String> {
    state.update_folder(&id, &name, &parent_id).await
}

#[tauri::command]
async fn delete_folder(state: State<'_, AppState>, id: String) -> Result<AppStatus, String> {
    state.delete_folder(&id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn add_card(
    state: State<'_, AppState>,
    title: String,
    cardholder_name: String,
    number: String,
    expiry_month: u32,
    expiry_year: u32,
    cvv: String,
    brand: String,
    notes: String,
    folder_id: String,
) -> Result<ItemDetail, String> {
    let number = Zeroizing::new(number);
    let cvv = Zeroizing::new(cvv);
    state
        .add_card(
            &title,
            &cardholder_name,
            &number,
            expiry_month,
            expiry_year,
            &cvv,
            &brand,
            &notes,
            &folder_id,
        )
        .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_card(
    state: State<'_, AppState>,
    id: String,
    title: String,
    cardholder_name: String,
    number: String,
    expiry_month: u32,
    expiry_year: u32,
    cvv: String,
    brand: String,
    notes: String,
    folder_id: String,
) -> Result<ItemDetail, String> {
    let number = Zeroizing::new(number);
    let cvv = Zeroizing::new(cvv);
    state
        .update_card(
            &id,
            &title,
            &cardholder_name,
            &number,
            expiry_month,
            expiry_year,
            &cvv,
            &brand,
            &notes,
            &folder_id,
        )
        .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn add_identity(
    state: State<'_, AppState>,
    title: String,
    first_name: String,
    last_name: String,
    email: String,
    phone: String,
    address_line1: String,
    address_line2: String,
    city: String,
    postal_code: String,
    country: String,
    notes: String,
    folder_id: String,
) -> Result<ItemDetail, String> {
    state
        .add_identity(
            &title,
            &first_name,
            &last_name,
            &email,
            &phone,
            &address_line1,
            &address_line2,
            &city,
            &postal_code,
            &country,
            &notes,
            &folder_id,
        )
        .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_identity(
    state: State<'_, AppState>,
    id: String,
    title: String,
    first_name: String,
    last_name: String,
    email: String,
    phone: String,
    address_line1: String,
    address_line2: String,
    city: String,
    postal_code: String,
    country: String,
    notes: String,
    folder_id: String,
) -> Result<ItemDetail, String> {
    state
        .update_identity(
            &id,
            &title,
            &first_name,
            &last_name,
            &email,
            &phone,
            &address_line1,
            &address_line2,
            &city,
            &postal_code,
            &country,
            &notes,
            &folder_id,
        )
        .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn add_passkey(
    state: State<'_, AppState>,
    item_id: String,
    rp_id: String,
    username: String,
    credential_id_hex: String,
    private_key_hex: String,
    user_handle_hex: String,
    algorithm: i64,
    sign_count: u32,
    transports: String,
) -> Result<ItemDetail, String> {
    let private_key_hex = Zeroizing::new(private_key_hex);
    let credential_id_hex = Zeroizing::new(credential_id_hex);
    let user_handle_hex = Zeroizing::new(user_handle_hex);
    let result = state
        .add_passkey(
            &item_id,
            &rp_id,
            &username,
            &credential_id_hex,
            &private_key_hex,
            &user_handle_hex,
            algorithm,
            sign_count,
            &transports,
        )
        .await;
    if result.is_ok() {
        spawn_passkey_provider("--sync-credentials");
    }
    result
}

#[tauri::command]
async fn remove_passkey(
    state: State<'_, AppState>,
    item_id: String,
    index: usize,
) -> Result<ItemDetail, String> {
    let result = state.remove_passkey(&item_id, index).await;
    if result.is_ok() {
        spawn_passkey_provider("--sync-credentials");
    }
    result
}

#[tauri::command]
async fn add_attachment(
    state: State<'_, AppState>,
    item_id: String,
    path: String,
) -> Result<ItemDetail, String> {
    state.add_attachment(&item_id, &path).await
}

#[tauri::command]
async fn remove_attachment(
    state: State<'_, AppState>,
    item_id: String,
    attachment_id: String,
) -> Result<ItemDetail, String> {
    state.remove_attachment(&item_id, &attachment_id).await
}

#[tauri::command]
async fn download_attachment(
    state: State<'_, AppState>,
    item_id: String,
    attachment_id: String,
    path: String,
) -> Result<u64, String> {
    state
        .download_attachment(&item_id, &attachment_id, &path)
        .await
}

#[tauri::command]
async fn totp_now(state: State<'_, AppState>, id: String) -> Result<TotpView, String> {
    state.totp_now(&id).await
}

#[tauri::command]
fn generate_password(length: usize, symbols: bool) -> Result<String, String> {
    backend::generate_password(length, symbols)
}

#[tauri::command]
fn touch_activity(state: State<'_, AppState>) {
    state.touch_activity();
}

#[tauri::command]
async fn delete_item(state: State<'_, AppState>, id: String) -> Result<AppStatus, String> {
    state.delete_item(&id).await
}

#[tauri::command]
async fn list_conflicts(state: State<'_, AppState>) -> Result<Vec<ConflictSummary>, String> {
    state.list_conflicts().await
}

#[tauri::command]
async fn resolve_conflict_field(
    state: State<'_, AppState>,
    item_id: String,
    field: String,
    index: usize,
) -> Result<AppStatus, String> {
    state.resolve_conflict_field(&item_id, &field, index).await
}

#[tauri::command]
async fn resolve_conflict_lifecycle(
    state: State<'_, AppState>,
    item_id: String,
    keep: bool,
) -> Result<AppStatus, String> {
    state.resolve_conflict_lifecycle(&item_id, keep).await
}

#[tauri::command]
async fn revoke_device(
    state: State<'_, AppState>,
    device_id: String,
    passphrase: String,
    recovery_code: String,
) -> Result<AppStatus, String> {
    let passphrase = Zeroizing::new(passphrase);
    let recovery_code = Zeroizing::new(recovery_code);
    state
        .revoke_device(&device_id, &passphrase, &recovery_code)
        .await
}

#[tauri::command]
async fn update_settings(
    state: State<'_, AppState>,
    device_name: String,
    relays: Vec<String>,
    sync_interval_secs: u64,
    auto_lock_minutes: u64,
) -> Result<AppStatus, String> {
    state
        .update_settings(&device_name, relays, sync_interval_secs, auto_lock_minutes)
        .await
}

#[tauri::command]
async fn add_peer(
    state: State<'_, AppState>,
    label: String,
    endpoint_id: String,
    addresses_text: String,
) -> Result<AppStatus, String> {
    state.add_peer(&label, &endpoint_id, &addresses_text).await
}

#[tauri::command]
async fn remove_peer(state: State<'_, AppState>, id: String) -> Result<AppStatus, String> {
    state.remove_peer(&id).await
}

#[tauri::command]
async fn create_invite(state: State<'_, AppState>) -> Result<backend::InviteView, String> {
    state.create_invite().await
}

#[tauri::command]
async fn get_pairing_state(state: State<'_, AppState>) -> Result<PairingStateView, String> {
    state.get_pairing_state().await
}

#[tauri::command]
async fn confirm_invite(state: State<'_, AppState>, sas: String) -> Result<AppStatus, String> {
    state.confirm_invite(&sas).await
}

#[tauri::command]
async fn cancel_invite(state: State<'_, AppState>) -> Result<AppStatus, String> {
    state.cancel_invite().await
}

#[tauri::command]
async fn join_start(
    state: State<'_, AppState>,
    invite_text: String,
    vault_name: String,
    device_name: String,
    passphrase: String,
) -> Result<JoinStartView, String> {
    let passphrase = Zeroizing::new(passphrase);
    state
        .join_start(&invite_text, &vault_name, &device_name, &passphrase)
        .await
}

#[tauri::command]
async fn join_confirm(state: State<'_, AppState>, sas: String) -> Result<JoinFinishResult, String> {
    let result = state.join_confirm(&sas).await;
    if result.is_ok() {
        spawn_passkey_provider("--sync-credentials");
    }
    result
}

#[tauri::command]
async fn join_cancel(state: State<'_, AppState>) -> Result<AppStatus, String> {
    state.join_cancel().await
}

#[tauri::command]
async fn complete_epoch_rotation(
    state: State<'_, AppState>,
    recovery_code: String,
) -> Result<AppStatus, String> {
    let recovery_code = Zeroizing::new(recovery_code);
    state.complete_epoch_rotation(&recovery_code).await
}

#[tauri::command]
async fn pick_open_file(
    title: String,
    filter_name: String,
    extensions: Vec<String>,
) -> Result<Option<String>, String> {
    Ok(backend::pick_open_file(&title, &filter_name, extensions).await)
}

#[tauri::command]
async fn pick_save_file(
    title: String,
    default_name: String,
    filter_name: String,
    extensions: Vec<String>,
) -> Result<Option<String>, String> {
    Ok(backend::pick_save_file(&title, &default_name, &filter_name, extensions).await)
}

#[tauri::command]
async fn export_backup_to(state: State<'_, AppState>, path: String) -> Result<BackupInfo, String> {
    state.export_backup_to(&path).await
}

#[tauri::command]
async fn preview_backup(
    state: State<'_, AppState>,
    path: String,
    passphrase: String,
    recovery_code: String,
) -> Result<BackupPreview, String> {
    let passphrase = Zeroizing::new(passphrase);
    let recovery_code = Zeroizing::new(recovery_code);
    state
        .preview_backup(&path, &passphrase, &recovery_code)
        .await
}

#[tauri::command]
async fn restore_backup(
    state: State<'_, AppState>,
    path: String,
    passphrase: String,
    recovery_code: String,
) -> Result<AppStatus, String> {
    let passphrase = Zeroizing::new(passphrase);
    let recovery_code = Zeroizing::new(recovery_code);
    let result = state
        .restore_backup(&path, &passphrase, &recovery_code)
        .await;
    if result.is_ok() {
        spawn_passkey_provider("--sync-credentials");
    }
    result
}

#[tauri::command]
async fn merge_backup(
    state: State<'_, AppState>,
    path: String,
    passphrase: String,
    recovery_code: String,
    prefer_newer: bool,
) -> Result<MergeResult, String> {
    let passphrase = Zeroizing::new(passphrase);
    let recovery_code = Zeroizing::new(recovery_code);
    state
        .merge_backup(&path, &passphrase, &recovery_code, prefer_newer)
        .await
}

#[tauri::command]
async fn preview_import(
    state: State<'_, AppState>,
    path: String,
    format: String,
    keyfile_path: String,
    password: String,
) -> Result<ImportPreview, String> {
    let password = Zeroizing::new(password);
    state
        .preview_import(&path, &format, &keyfile_path, &password)
        .await
}

#[tauri::command]
async fn import_file(
    state: State<'_, AppState>,
    path: String,
    format: String,
    keyfile_path: String,
    password: String,
) -> Result<ImportSummary, String> {
    let password = Zeroizing::new(password);
    state
        .import_file(&path, &format, &keyfile_path, &password)
        .await
}

#[tauri::command]
async fn export_plaintext(
    state: State<'_, AppState>,
    path: String,
    format: String,
    passphrase: String,
) -> Result<ExportSummary, String> {
    let passphrase = Zeroizing::new(passphrase);
    state.export_plaintext(&path, &format, &passphrase).await
}

#[tauri::command]
async fn sync_now(state: State<'_, AppState>) -> Result<AppStatus, String> {
    state.sync_now().await
}

fn main() {
    #[cfg(target_os = "macos")]
    let builder = tauri::Builder::default().menu(Menu::default);
    #[cfg(not(target_os = "macos"))]
    let builder = tauri::Builder::default();
    builder
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .map_err(|err| format!("App-Datenverzeichnis: {err}"))?;
            let paths = AppPaths::new(data_dir)?;
            let state = AppState::new(paths)?;
            app.manage(state);
            if let Err(err) = broker::start_broker(app.handle().clone()) {
                eprintln!("Warnung: Desktop-Bridge konnte nicht gestartet werden ({err}).");
            }
            spawn_passkey_provider("--register");

            // Tray support is best-effort: minimal Linux desktops may not
            // provide an AppIndicator host. The app still works without a tray
            // and then exits normally when the window is closed.
            let tray_result = (|| -> tauri::Result<()> {
                let icon = match app.default_window_icon().cloned() {
                    Some(icon) => icon,
                    None => tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png"))?,
                };
                let show_item =
                    MenuItem::with_id(app, "show", "Fenster anzeigen", true, None::<&str>)?;
                let sync_item =
                    MenuItem::with_id(app, "sync", "Jetzt synchronisieren", true, None::<&str>)?;
                let lock_item =
                    MenuItem::with_id(app, "lock", "Sperren", true, None::<&str>)?;
                let quit_item = MenuItem::with_id(app, "quit", "Beenden", true, None::<&str>)?;
                let menu =
                    Menu::with_items(app, &[&show_item, &sync_item, &lock_item, &quit_item])?;
                TrayIconBuilder::with_id("main-tray")
                    .icon(icon)
                    .tooltip("Safeky – gesperrt")
                    .menu(&menu)
                    .show_menu_on_left_click(false)
                    .on_menu_event(|app, event| match event.id().as_ref() {
                        "show" => show_main_window(app),
                        "sync" => {
                            let app = app.clone();
                            tauri::async_runtime::spawn(async move {
                                run_sync_from_tray(app).await;
                            });
                        }
                        "lock" => {
                            let app = app.clone();
                            tauri::async_runtime::spawn(async move {
                                run_lock_from_tray(app).await;
                            });
                        }
                        "quit" => {
                            let state = app.state::<AppState>();
                            state.quitting.store(true, Ordering::SeqCst);
                            app.exit(0);
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            show_main_window(tray.app_handle());
                        }
                    })
                    .build(app)?;
                Ok(())
            })();
            match tray_result {
                Ok(()) => {
                    app.state::<AppState>()
                        .tray_available
                        .store(true, Ordering::SeqCst);
                }
                Err(err) => {
                    eprintln!(
                        "Warnung: Tray-Symbol konnte nicht erstellt werden ({err}); Fenster-Schließen beendet die App."
                    );
                }
            }

            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                update_tray_and_emit(&handle).await;
                background_sync_loop(handle).await;
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                let state = app.state::<AppState>();
                if !state.quitting.load(Ordering::SeqCst) {
                    if state.tray_available.load(Ordering::SeqCst) {
                        api.prevent_close();
                        let _ = window.hide();
                    } else {
                        state.quitting.store(true, Ordering::SeqCst);
                        app.exit(0);
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            create_vault,
            unlock_vault,
            lock_vault,
            list_items,
            get_item,
            add_login,
            add_note,
            update_login,
            update_note,
            list_folders,
            add_folder,
            update_folder,
            delete_folder,
            add_card,
            update_card,
            add_identity,
            update_identity,
            add_passkey,
            remove_passkey,
            add_attachment,
            remove_attachment,
            download_attachment,
            totp_now,
            generate_password,
            touch_activity,
            delete_item,
            list_conflicts,
            resolve_conflict_field,
            resolve_conflict_lifecycle,
            revoke_device,
            update_settings,
            add_peer,
            remove_peer,
            create_invite,
            get_pairing_state,
            confirm_invite,
            cancel_invite,
            join_start,
            join_confirm,
            join_cancel,
            complete_epoch_rotation,
            pick_open_file,
            pick_save_file,
            export_backup_to,
            preview_backup,
            restore_backup,
            merge_backup,
            preview_import,
            import_file,
            export_plaintext,
            sync_now,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Safeky")
        .run(|app_handle, event| {
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen {
                has_visible_windows,
                ..
            } = event
                && !has_visible_windows
            {
                show_main_window(app_handle);
            }
            #[cfg(not(target_os = "macos"))]
            let _ = (app_handle, event);
        });
}
