// SPDX-License-Identifier: GPL-3.0-or-later
//! Registration, credential metadata sync, Windows Hello user verification and
//! authenticated broker calls for the Windows passkey provider.

use std::ffi::c_void;
use std::ptr;
use std::slice;

use serde_json::{Value, json};
use safeky_bridge::default_data_dir;
use safeky_passkey::{PasskeyError, hex_decode};

use crate::win::{
    self, E_FAIL, GUID, HRESULT, NTE_BAD_SIGNATURE, NTE_DEVICE_NOT_FOUND, NTE_DEVICE_NOT_READY,
    NTE_EXISTS, NTE_INVALID_PARAMETER, NTE_NOT_FOUND, NTE_NOT_SUPPORTED,
    PluginAddAuthenticatorOptions, PluginAddAuthenticatorResponse, PluginCredentialDetails,
    PluginUpdateAuthenticatorDetails, PluginUserVerificationRequest, SAFEKY_PASSKEY_CLSID,
    WeBauthnApi, failed, is_success, to_wide, webauthn_api,
};

pub const PROVIDER_DISPLAY_NAME: &str = "Safeky";
const PLUGIN_RP_ID: &str = "safeky.local";
const UV_DISPLAY_HINT: &str = "Passkey mit Safeky bestätigen";

pub fn register_plugin() -> Result<(), String> {
    let api = webauthn_api().ok_or_else(|| {
        "webauthn.dll Plugin-API nicht verfügbar (Windows 11 24H2/25H2 mit Plugin-Update nötig)"
            .to_owned()
    })?;
    let info = safeky_passkey::authenticator_get_info_cbor()
        .map_err(|err| format!("authenticatorGetInfo: {err}"))?;
    let name = to_wide(PROVIDER_DISPLAY_NAME);
    let plugin_rp_id = to_wide(PLUGIN_RP_ID);
    let mut state: i32 = 0;
    let already_registered = unsafe {
        is_success((api.plugin_get_authenticator_state)(&SAFEKY_PASSKEY_CLSID, &mut state))
    };
    if already_registered {
        let details = PluginUpdateAuthenticatorDetails {
            authenticator_name: name.as_ptr(),
            rclsid: &SAFEKY_PASSKEY_CLSID,
            rclsid_new: &SAFEKY_PASSKEY_CLSID,
            light_theme_logo_svg: ptr::null(),
            dark_theme_logo_svg: ptr::null(),
            cb_authenticator_info: info.len() as u32,
            pb_authenticator_info: info.as_ptr(),
            c_supported_rp_ids: 0,
            ppwsz_supported_rp_ids: ptr::null(),
        };
        let hr = unsafe { (api.plugin_update_authenticator_details)(&details) };
        if is_success(hr) {
            return Ok(());
        }
        // Fall through to Add below: older builds may report state but reject updates.
    }
    let options = PluginAddAuthenticatorOptions {
        authenticator_name: name.as_ptr(),
        rclsid: &SAFEKY_PASSKEY_CLSID,
        plugin_rp_id: plugin_rp_id.as_ptr(),
        light_theme_logo_svg: ptr::null(),
        dark_theme_logo_svg: ptr::null(),
        cb_authenticator_info: info.len() as u32,
        pb_authenticator_info: info.as_ptr(),
        c_supported_rp_ids: 0,
        ppwsz_supported_rp_ids: ptr::null(),
    };
    let mut response: *mut PluginAddAuthenticatorResponse = ptr::null_mut();
    let hr = unsafe { (api.plugin_add_authenticator)(&options, &mut response) };
    if !response.is_null() {
        unsafe { (api.plugin_free_add_authenticator_response)(response) };
    }
    if is_success(hr) {
        Ok(())
    } else {
        Err(format!(
            "WebAuthNPluginAddAuthenticator fehlgeschlagen: HRESULT 0x{:08X}",
            hr as u32
        ))
    }
}

pub fn unregister_plugin() -> Result<(), String> {
    let api = webauthn_api().ok_or_else(|| "webauthn.dll Plugin-API nicht verfügbar".to_owned())?;
    let hr = unsafe { (api.plugin_remove_authenticator)(&SAFEKY_PASSKEY_CLSID) };
    if is_success(hr) {
        Ok(())
    } else {
        Err(format!(
            "WebAuthNPluginRemoveAuthenticator fehlgeschlagen: HRESULT 0x{:08X}",
            hr as u32
        ))
    }
}

/// Register the COM LocalServer32 entry for development/testing without an
/// MSIX package. Packaged builds get the registration from the Appx manifest.
pub fn register_dev_com_server() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|err| format!("eigener Pfad: {err}"))?;
    let subkey = to_wide(&format!(
        "Software\\Classes\\CLSID\\{}\\LocalServer32",
        SAFEKY_PASSKEY_CLSID.to_registry_string()
    ));
    let command = format!("\"{}\" -PluginActivated", exe.display());
    let command_wide = to_wide(&command);
    let empty = to_wide("");
    unsafe {
        let mut key: usize = 0;
        let mut disposition: u32 = 0;
        let status = win::RegCreateKeyExW(
            win::HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            ptr::null(),
            0,
            win::KEY_WRITE,
            ptr::null_mut(),
            &mut key,
            &mut disposition,
        );
        if status != 0 {
            return Err(format!("RegCreateKeyExW: Fehler {status}"));
        }
        let bytes = command_wide.len() * std::mem::size_of::<u16>();
        let status = win::RegSetValueExW(
            key,
            empty.as_ptr(),
            0,
            win::REG_SZ,
            command_wide.as_ptr().cast::<u8>(),
            bytes as u32,
        );
        win::RegCloseKey(key);
        if status != 0 {
            return Err(format!("RegSetValueExW: Fehler {status}"));
        }
    }
    Ok(())
}

pub fn broker_call(method: &str, params: Value) -> Result<Value, String> {
    safeky_bridge::call_blocking(&default_data_dir(), method, params)
}

/// Append a secret-free diagnostic line to `passkey-provider.log` in the app
/// data directory. Only action names, registration state and error messages
/// are recorded; never passkey material, usernames or vault contents.
pub fn log_provider(message: &str) {
    use std::io::Write;
    let dir = default_data_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("passkey-provider.log"))
    {
        let _ = writeln!(file, "{message}");
    }
}

pub fn map_broker_error(error: &str) -> HRESULT {
    if error == "vault_locked" {
        NTE_DEVICE_NOT_READY
    } else if error == "passkey_not_found" {
        NTE_NOT_FOUND
    } else if error == "passkey_already_exists" {
        NTE_EXISTS
    } else if error == "user_verification_required" {
        NTE_INVALID_PARAMETER
    } else if error.starts_with("Desktop-Bridge nicht bereit")
        || error.starts_with("Desktop-App nicht erreichbar")
    {
        NTE_DEVICE_NOT_FOUND
    } else {
        NTE_INVALID_PARAMETER
    }
}

pub fn map_passkey_error(error: PasskeyError) -> HRESULT {
    match error {
        PasskeyError::UnsupportedAlgorithm => NTE_NOT_SUPPORTED,
        PasskeyError::PasskeyNotFound => NTE_NOT_FOUND,
        PasskeyError::PasskeyAlreadyExists => NTE_EXISTS,
        _ => NTE_INVALID_PARAMETER,
    }
}

pub fn vault_unlocked() -> bool {
    broker_call("passkey_status", json!({}))
        .ok()
        .and_then(|data| data.get("unlocked").and_then(Value::as_bool))
        .unwrap_or(false)
}

unsafe fn copy_and_free_public_key(
    api: &WeBauthnApi,
    ptr: *mut u8,
    len: u32,
) -> Result<Vec<u8>, HRESULT> {
    if ptr.is_null() || len == 0 || len > 16_384 {
        if !ptr.is_null() {
            unsafe { (api.plugin_free_public_key_response)(ptr) };
        }
        return Err(NTE_BAD_SIGNATURE);
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len as usize) }.to_vec();
    unsafe { (api.plugin_free_public_key_response)(ptr) };
    Ok(bytes)
}

pub unsafe fn verify_request_signature(
    api: &WeBauthnApi,
    encoded_request: &[u8],
    signature_ptr: *mut u8,
    signature_len: u32,
) -> Result<(), HRESULT> {
    if signature_ptr.is_null() || signature_len == 0 || signature_len > 16_384 {
        return Err(NTE_BAD_SIGNATURE);
    }
    let signature = unsafe { slice::from_raw_parts(signature_ptr, signature_len as usize) };
    let mut key_len = 0u32;
    let mut key_ptr: *mut u8 = ptr::null_mut();
    let hr = unsafe {
        (api.plugin_get_operation_signing_public_key)(
            &SAFEKY_PASSKEY_CLSID,
            &mut key_len,
            &mut key_ptr,
        )
    };
    if failed(hr) {
        return Err(if hr == 0 { NTE_BAD_SIGNATURE } else { hr });
    }
    let public_key = unsafe { copy_and_free_public_key(api, key_ptr, key_len)? };
    if win::verify_cng_signature(&public_key, encoded_request, signature) {
        Ok(())
    } else {
        Err(NTE_BAD_SIGNATURE)
    }
}

pub unsafe fn perform_user_verification(
    api: &WeBauthnApi,
    hwnd: *mut c_void,
    transaction_id: &GUID,
    username: Option<&str>,
    encoded_request: &[u8],
) -> Result<(), HRESULT> {
    let username_wide = username
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(to_wide);
    let hint_wide = to_wide(UV_DISPLAY_HINT);
    let request = PluginUserVerificationRequest {
        hwnd,
        rguid_transaction_id: transaction_id,
        pwsz_username: username_wide
            .as_ref()
            .map_or(ptr::null(), |value| value.as_ptr()),
        pwsz_display_hint: hint_wide.as_ptr(),
    };
    let mut response_len = 0u32;
    let mut response_ptr: *mut u8 = ptr::null_mut();
    let hr = unsafe {
        (api.plugin_perform_user_verification)(&request, &mut response_len, &mut response_ptr)
    };
    if failed(hr) {
        if !response_ptr.is_null() {
            unsafe { (api.plugin_free_user_verification_response)(response_ptr) };
        }
        return Err(hr);
    }
    if response_ptr.is_null() || response_len == 0 || response_len > 16_384 {
        if !response_ptr.is_null() {
            unsafe { (api.plugin_free_user_verification_response)(response_ptr) };
        }
        return Err(NTE_BAD_SIGNATURE);
    }
    let signature = unsafe { slice::from_raw_parts(response_ptr, response_len as usize) }.to_vec();
    unsafe { (api.plugin_free_user_verification_response)(response_ptr) };

    let mut key_len = 0u32;
    let mut key_ptr: *mut u8 = ptr::null_mut();
    let hr = unsafe {
        (api.plugin_get_user_verification_public_key)(
            &SAFEKY_PASSKEY_CLSID,
            &mut key_len,
            &mut key_ptr,
        )
    };
    if failed(hr) {
        return Err(if hr == 0 { E_FAIL } else { hr });
    }
    let public_key = unsafe { copy_and_free_public_key(api, key_ptr, key_len)? };
    if win::verify_cng_signature(&public_key, encoded_request, &signature) {
        Ok(())
    } else {
        Err(NTE_BAD_SIGNATURE)
    }
}

pub fn sync_credentials_metadata() -> Result<(), String> {
    let api = webauthn_api().ok_or_else(|| "webauthn.dll Plugin-API nicht verfügbar".to_owned())?;
    let data = broker_call("passkeys_list", json!({}))?;
    let list = data
        .get("passkeys")
        .and_then(Value::as_array)
        .ok_or_else(|| "passkeys_list-Antwort ohne Liste".to_owned())?;
    let entries = list
        .iter()
        .map(CredentialEntry::from_value)
        .collect::<Result<Vec<_>, String>>()?;
    let hr = unsafe { (api.plugin_remove_all_credentials)(&SAFEKY_PASSKEY_CLSID) };
    if failed(hr) {
        return Err(format!(
            "WebAuthNPluginAuthenticatorRemoveAllCredentials: HRESULT 0x{:08X}",
            hr as u32
        ));
    }
    if entries.is_empty() {
        return Ok(());
    }
    let details = entries
        .iter()
        .map(|entry| PluginCredentialDetails {
            cb_credential_id: entry.credential_id.len() as u32,
            pb_credential_id: entry.credential_id.as_ptr(),
            pwsz_rp_id: entry.rp_id.as_ptr(),
            pwsz_rp_name: entry.rp_name.as_ptr(),
            cb_user_id: entry.user_id.len() as u32,
            pb_user_id: entry.user_id.as_ptr(),
            pwsz_user_name: entry.user_name.as_ptr(),
            pwsz_user_display_name: entry.user_display_name.as_ptr(),
        })
        .collect::<Vec<_>>();
    let hr = unsafe {
        (api.plugin_add_credentials)(
            &SAFEKY_PASSKEY_CLSID,
            details.len() as u32,
            details.as_ptr(),
        )
    };
    if failed(hr) {
        return Err(format!(
            "WebAuthNPluginAuthenticatorAddCredentials: HRESULT 0x{:08X}",
            hr as u32
        ));
    }
    Ok(())
}

struct CredentialEntry {
    credential_id: Vec<u8>,
    rp_id: Vec<u16>,
    rp_name: Vec<u16>,
    user_id: Vec<u8>,
    user_name: Vec<u16>,
    user_display_name: Vec<u16>,
}

impl CredentialEntry {
    fn from_value(value: &Value) -> Result<Self, String> {
        let credential_id = hex_decode(
            value
                .get("credential_id")
                .and_then(Value::as_str)
                .ok_or("credential_id fehlt")?,
        )
        .map_err(|err| err.to_string())?;
        let rp_id = value
            .get("rp_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let rp_name = value
            .get("item_title")
            .and_then(Value::as_str)
            .filter(|title| !title.trim().is_empty())
            .unwrap_or(rp_id);
        let username = value
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let display_name = value
            .get("user_display_name")
            .and_then(Value::as_str)
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(username);
        let user_id = value
            .get("user_handle")
            .and_then(Value::as_str)
            .map(hex_decode)
            .transpose()
            .map_err(|err| err.to_string())?
            .unwrap_or_default();
        Ok(Self {
            credential_id,
            rp_id: to_wide(rp_id),
            rp_name: to_wide(rp_name),
            user_id,
            user_name: to_wide(username),
            user_display_name: to_wide(display_name),
        })
    }
}

pub fn decode_hex_or_error(value: &Value, field: &str) -> Result<Vec<u8>, HRESULT> {
    let text = value.get(field).and_then(Value::as_str).unwrap_or("");
    hex_decode(text).map_err(|_| NTE_INVALID_PARAMETER)
}
