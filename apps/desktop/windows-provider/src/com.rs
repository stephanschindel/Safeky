// SPDX-License-Identifier: GPL-3.0-or-later
//! In-process COM implementation of `IPluginAuthenticator` plus the
//! `IClassFactory` used by the Windows WebAuthn plugin loader.

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;

use serde_json::{Value, json};
use safeky_passkey::ctap;

use crate::provider;
use crate::win::{
    self, CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, CLASS_E_NOAGGREGATION, E_FAIL,
    E_INVALIDARG, E_NOINTERFACE, E_OUTOFMEMORY, GUID, HRESULT, IID_ICLASS_FACTORY, IID_IPLUGIN_AUTHENTICATOR,
    IID_IUNKNOWN, Msg, NTE_EXISTS, NTE_NOT_FOUND, NTE_NOT_SUPPORTED, NTE_USER_CANCELLED,
    PLUGIN_LOCKED, PLUGIN_UNLOCKED, PluginCancelOperationRequest, PluginOperationRequest,
    PluginOperationResponse, REGCLS_MULTIPLEUSE, SAFEKY_PASSKEY_CLSID, S_OK,
    WEBAUTHN_PLUGIN_REQUEST_TYPE_CTAP2_CBOR, failed, hresult_from_win32, is_success,
    webauthn_api,
};

#[repr(C)]
struct IPluginAuthenticatorVtbl {
    query_interface: unsafe extern "system" fn(*mut PluginAuthenticator, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut PluginAuthenticator) -> u32,
    release: unsafe extern "system" fn(*mut PluginAuthenticator) -> u32,
    make_credential: unsafe extern "system" fn(
        *mut PluginAuthenticator,
        *const PluginOperationRequest,
        *mut PluginOperationResponse,
    ) -> HRESULT,
    get_assertion: unsafe extern "system" fn(
        *mut PluginAuthenticator,
        *const PluginOperationRequest,
        *mut PluginOperationResponse,
    ) -> HRESULT,
    cancel_operation: unsafe extern "system" fn(
        *mut PluginAuthenticator,
        *const PluginCancelOperationRequest,
    ) -> HRESULT,
    get_lock_status: unsafe extern "system" fn(*mut PluginAuthenticator, *mut i32) -> HRESULT,
}

#[repr(C)]
struct PluginAuthenticator {
    vtable: *const IPluginAuthenticatorVtbl,
    refcount: AtomicU32,
    active_transaction: Mutex<Option<GUID>>,
    cancelled: AtomicBool,
}

static PLUGIN_VTABLE: IPluginAuthenticatorVtbl = IPluginAuthenticatorVtbl {
    query_interface: plugin_query_interface,
    add_ref: plugin_add_ref,
    release: plugin_release,
    make_credential: plugin_make_credential,
    get_assertion: plugin_get_assertion,
    cancel_operation: plugin_cancel_operation,
    get_lock_status: plugin_get_lock_status,
};

impl PluginAuthenticator {
    fn new() -> Box<Self> {
        Box::new(Self {
            vtable: &PLUGIN_VTABLE,
            refcount: AtomicU32::new(1),
            active_transaction: Mutex::new(None),
            cancelled: AtomicBool::new(false),
        })
    }
}

unsafe extern "system" fn plugin_query_interface(
    this: *mut PluginAuthenticator,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if this.is_null() || riid.is_null() || ppv.is_null() {
        return E_INVALIDARG;
    }
    unsafe { *ppv = ptr::null_mut() };
    let iid = unsafe { *riid };
    if iid != IID_IUNKNOWN && iid != IID_IPLUGIN_AUTHENTICATOR {
        return E_NOINTERFACE;
    }
    unsafe {
        (*this).refcount.fetch_add(1, Ordering::SeqCst);
        *ppv = this.cast();
    }
    S_OK
}

unsafe extern "system" fn plugin_add_ref(this: *mut PluginAuthenticator) -> u32 {
    if this.is_null() {
        return 0;
    }
    unsafe { (*this).refcount.fetch_add(1, Ordering::SeqCst) + 1 }
}

unsafe extern "system" fn plugin_release(this: *mut PluginAuthenticator) -> u32 {
    if this.is_null() {
        return 0;
    }
    let previous = unsafe { (*this).refcount.fetch_sub(1, Ordering::SeqCst) };
    if previous == 1 {
        drop(unsafe { Box::from_raw(this) });
        0
    } else {
        previous - 1
    }
}

struct OperationGuard<'a> {
    active: &'a Mutex<Option<GUID>>,
    cancelled: &'a AtomicBool,
}

impl Drop for OperationGuard<'_> {
    fn drop(&mut self) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *active = None;
        self.cancelled.store(false, Ordering::SeqCst);
    }
}

fn begin_operation<'a>(
    this: &'a PluginAuthenticator,
    transaction_id: GUID,
) -> Result<OperationGuard<'a>, HRESULT> {
    let mut active = this
        .active_transaction
        .lock()
        .map_err(|_| E_FAIL)?;
    if active.is_some() {
        return Err(hresult_from_win32(170)); // ERROR_BUSY
    }
    *active = Some(transaction_id);
    this.cancelled.store(false, Ordering::SeqCst);
    drop(active);
    Ok(OperationGuard {
        active: &this.active_transaction,
        cancelled: &this.cancelled,
    })
}

unsafe extern "system" fn plugin_make_credential(
    this: *mut PluginAuthenticator,
    request: *const PluginOperationRequest,
    response: *mut PluginOperationResponse,
) -> HRESULT {
    if this.is_null() || request.is_null() || response.is_null() {
        return E_INVALIDARG;
    }
    unsafe {
        (*response).cb_encoded_response = 0;
        (*response).pb_encoded_response = ptr::null_mut();
    }
    let transaction_id = unsafe { (*request).transaction_id };
    let plugin = unsafe { &*this };
    let guard = match begin_operation(plugin, transaction_id) {
        Ok(guard) => guard,
        Err(hr) => return hr,
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        unsafe { make_credential_inner(plugin, request, response) }
    }))
    .unwrap_or(E_FAIL);
    drop(guard);
    result
}

unsafe extern "system" fn plugin_get_assertion(
    this: *mut PluginAuthenticator,
    request: *const PluginOperationRequest,
    response: *mut PluginOperationResponse,
) -> HRESULT {
    if this.is_null() || request.is_null() || response.is_null() {
        return E_INVALIDARG;
    }
    unsafe {
        (*response).cb_encoded_response = 0;
        (*response).pb_encoded_response = ptr::null_mut();
    }
    let transaction_id = unsafe { (*request).transaction_id };
    let plugin = unsafe { &*this };
    let guard = match begin_operation(plugin, transaction_id) {
        Ok(guard) => guard,
        Err(hr) => return hr,
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        unsafe { get_assertion_inner(plugin, request, response) }
    }))
    .unwrap_or(E_FAIL);
    drop(guard);
    result
}

unsafe extern "system" fn plugin_cancel_operation(
    this: *mut PluginAuthenticator,
    request: *const PluginCancelOperationRequest,
) -> HRESULT {
    if this.is_null() || request.is_null() {
        return E_INVALIDARG;
    }
    let plugin = unsafe { &*this };
    let requested = unsafe { (*request).transaction_id };
    let active = plugin
        .active_transaction
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if *active == Some(requested) {
        plugin.cancelled.store(true, Ordering::SeqCst);
        S_OK
    } else {
        NTE_NOT_FOUND
    }
}

unsafe extern "system" fn plugin_get_lock_status(
    this: *mut PluginAuthenticator,
    lock_status: *mut i32,
) -> HRESULT {
    if this.is_null() || lock_status.is_null() {
        return E_INVALIDARG;
    }
    let status = if provider::vault_unlocked() {
        PLUGIN_UNLOCKED
    } else {
        PLUGIN_LOCKED
    };
    unsafe { *lock_status = status };
    S_OK
}

unsafe fn make_credential_inner(
    plugin: &PluginAuthenticator,
    request: *const PluginOperationRequest,
    response: *mut PluginOperationResponse,
) -> HRESULT {
    let request = unsafe { &*request };
    if request.request_type != WEBAUTHN_PLUGIN_REQUEST_TYPE_CTAP2_CBOR {
        return NTE_NOT_SUPPORTED;
    }
    if request.pb_encoded_request.is_null() || request.cb_encoded_request == 0 {
        return E_INVALIDARG;
    }
    let encoded = unsafe {
        std::slice::from_raw_parts(
            request.pb_encoded_request,
            request.cb_encoded_request as usize,
        )
    };
    let api = match webauthn_api() {
        Some(api) => api,
        None => return NTE_NOT_SUPPORTED,
    };
    if let Err(hr) = unsafe {
        provider::verify_request_signature(
            api,
            encoded,
            request.pb_request_signature,
            request.cb_request_signature,
        )
    } {
        return hr;
    }
    let parsed = match ctap::parse_make_credential_request(encoded) {
        Ok(parsed) => parsed,
        Err(err) => return provider::map_passkey_error(err),
    };
    if let Err(err) = parsed.ensure_es256() {
        return provider::map_passkey_error(err);
    }
    let rp_id = match safeky_passkey::validate_rp_id(&parsed.rp_id) {
        Ok(rp_id) => rp_id,
        Err(err) => return provider::map_passkey_error(err),
    };

    // Lock check and duplicate exclusion before prompting for Windows Hello.
    let list = match provider::broker_call("passkeys_list", json!({ "rp_id": rp_id })) {
        Ok(data) => data,
        Err(err) => return provider::map_broker_error(&err),
    };
    let exclude_hex = parsed
        .exclude_credentials
        .iter()
        .map(|id| safeky_passkey::hex_encode(id))
        .collect::<Vec<_>>();
    if !exclude_hex.is_empty()
        && list
            .get("passkeys")
            .and_then(Value::as_array)
            .is_some_and(|passkeys| {
                passkeys.iter().any(|passkey| {
                    passkey
                        .get("credential_id")
                        .and_then(Value::as_str)
                        .is_some_and(|id| exclude_hex.iter().any(|excluded| excluded == id))
                })
            })
    {
        return NTE_EXISTS;
    }

    if let Err(hr) = unsafe {
        provider::perform_user_verification(
            api,
            request.hwnd,
            &request.transaction_id,
            (!parsed.username.trim().is_empty()).then_some(parsed.username.as_str()),
            encoded,
        )
    } {
        return hr;
    }
    if plugin.cancelled.load(Ordering::SeqCst) {
        return NTE_USER_CANCELLED;
    }

    let params = json!({
        "rp_id": rp_id,
        "rp_name": parsed.rp_name,
        "user_handle": safeky_passkey::hex_encode(&parsed.user_handle),
        "username": parsed.username,
        "user_display_name": parsed.user_display_name,
        "client_data_hash": safeky_passkey::hex_encode(&parsed.client_data_hash),
        "exclude_credentials": exclude_hex,
        "user_verified": true,
    });
    let created = match provider::broker_call("passkey_create", params) {
        Ok(data) => data,
        Err(err) => return provider::map_broker_error(&err),
    };
    if plugin.cancelled.load(Ordering::SeqCst) {
        return NTE_USER_CANCELLED;
    }
    let auth_data = match provider::decode_hex_or_error(&created, "auth_data") {
        Ok(bytes) => bytes,
        Err(hr) => return hr,
    };
    let ctap_response = match ctap::encode_make_credential_response(&auth_data) {
        Ok(bytes) => bytes,
        Err(err) => return provider::map_passkey_error(err),
    };
    let result = unsafe { write_response(response, &ctap_response) };
    if is_success(result) {
        let _ = provider::sync_credentials_metadata();
    }
    result
}

unsafe fn get_assertion_inner(
    plugin: &PluginAuthenticator,
    request: *const PluginOperationRequest,
    response: *mut PluginOperationResponse,
) -> HRESULT {
    let request = unsafe { &*request };
    if request.request_type != WEBAUTHN_PLUGIN_REQUEST_TYPE_CTAP2_CBOR {
        return NTE_NOT_SUPPORTED;
    }
    if request.pb_encoded_request.is_null() || request.cb_encoded_request == 0 {
        return E_INVALIDARG;
    }
    let encoded = unsafe {
        std::slice::from_raw_parts(
            request.pb_encoded_request,
            request.cb_encoded_request as usize,
        )
    };
    let api = match webauthn_api() {
        Some(api) => api,
        None => return NTE_NOT_SUPPORTED,
    };
    if let Err(hr) = unsafe {
        provider::verify_request_signature(
            api,
            encoded,
            request.pb_request_signature,
            request.cb_request_signature,
        )
    } {
        return hr;
    }
    let parsed = match ctap::parse_get_assertion_request(encoded) {
        Ok(parsed) => parsed,
        Err(err) => return provider::map_passkey_error(err),
    };
    let rp_id = match safeky_passkey::validate_rp_id(&parsed.rp_id) {
        Ok(rp_id) => rp_id,
        Err(err) => return provider::map_passkey_error(err),
    };
    let list = match provider::broker_call("passkeys_list", json!({ "rp_id": rp_id })) {
        Ok(data) => data,
        Err(err) => return provider::map_broker_error(&err),
    };
    let allow_hex = parsed
        .allow_credentials
        .iter()
        .map(|id| safeky_passkey::hex_encode(id))
        .collect::<Vec<_>>();
    let passkeys = list
        .get("passkeys")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let matched = passkeys.iter().find(|passkey| {
        allow_hex.is_empty()
            || passkey
                .get("credential_id")
                .and_then(Value::as_str)
                .is_some_and(|id| allow_hex.iter().any(|allowed| allowed == id))
    });
    let Some(matched) = matched else {
        return NTE_NOT_FOUND;
    };
    let username = matched
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if let Err(hr) = unsafe {
        provider::perform_user_verification(
            api,
            request.hwnd,
            &request.transaction_id,
            (!username.trim().is_empty()).then_some(username.as_str()),
            encoded,
        )
    } {
        return hr;
    }
    if plugin.cancelled.load(Ordering::SeqCst) {
        return NTE_USER_CANCELLED;
    }
    let params = json!({
        "rp_id": rp_id,
        "client_data_hash": safeky_passkey::hex_encode(&parsed.client_data_hash),
        "allow_credentials": allow_hex,
        "user_verified": true,
    });
    let assertion = match provider::broker_call("passkey_get", params) {
        Ok(data) => data,
        Err(err) => return provider::map_broker_error(&err),
    };
    if plugin.cancelled.load(Ordering::SeqCst) {
        return NTE_USER_CANCELLED;
    }
    let credential_id = match provider::decode_hex_or_error(&assertion, "credential_id") {
        Ok(bytes) => bytes,
        Err(hr) => return hr,
    };
    let auth_data = match provider::decode_hex_or_error(&assertion, "auth_data") {
        Ok(bytes) => bytes,
        Err(hr) => return hr,
    };
    let signature = match provider::decode_hex_or_error(&assertion, "signature") {
        Ok(bytes) => bytes,
        Err(hr) => return hr,
    };
    let user_handle = provider::decode_hex_or_error(&assertion, "user_handle").unwrap_or_default();
    let response_username = assertion
        .get("username")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty());
    let display_name = assertion
        .get("user_display_name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty());
    let number_of_credentials = assertion
        .get("number_of_credentials")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok());
    let ctap_response = match ctap::encode_get_assertion_response(
        &ctap::GetAssertionResponse {
            credential_id: &credential_id,
            auth_data: &auth_data,
            signature: &signature,
            user_handle: (!user_handle.is_empty()).then_some(user_handle.as_slice()),
            username: response_username,
            user_display_name: display_name,
            number_of_credentials,
        },
    ) {
        Ok(bytes) => bytes,
        Err(err) => return provider::map_passkey_error(err),
    };
    unsafe { write_response(response, &ctap_response) }
}

unsafe fn write_response(response: *mut PluginOperationResponse, bytes: &[u8]) -> HRESULT {
    if response.is_null() || bytes.is_empty() {
        return E_INVALIDARG;
    }
    let allocation = unsafe { win::CoTaskMemAlloc(bytes.len()) } as *mut u8;
    if allocation.is_null() {
        return E_OUTOFMEMORY;
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), allocation, bytes.len());
        (*response).cb_encoded_response = bytes.len() as u32;
        (*response).pb_encoded_response = allocation;
    }
    S_OK
}

// ---------------------------------------------------------------------------
// IClassFactory
// ---------------------------------------------------------------------------

#[repr(C)]
struct IClassFactoryVtbl {
    query_interface: unsafe extern "system" fn(*mut ClassFactory, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut ClassFactory) -> u32,
    release: unsafe extern "system" fn(*mut ClassFactory) -> u32,
    create_instance: unsafe extern "system" fn(
        *mut ClassFactory,
        *mut c_void,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT,
    lock_server: unsafe extern "system" fn(*mut ClassFactory, i32) -> HRESULT,
}

#[repr(C)]
struct ClassFactory {
    vtable: *const IClassFactoryVtbl,
    refcount: AtomicU32,
}

static CLASS_FACTORY_VTABLE: IClassFactoryVtbl = IClassFactoryVtbl {
    query_interface: factory_query_interface,
    add_ref: factory_add_ref,
    release: factory_release_raw,
    create_instance: factory_create_instance,
    lock_server: factory_lock_server,
};

unsafe extern "system" fn factory_query_interface(
    this: *mut ClassFactory,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if this.is_null() || riid.is_null() || ppv.is_null() {
        return E_INVALIDARG;
    }
    unsafe { *ppv = ptr::null_mut() };
    let iid = unsafe { *riid };
    if iid != IID_IUNKNOWN && iid != IID_ICLASS_FACTORY {
        return E_NOINTERFACE;
    }
    unsafe {
        (*this).refcount.fetch_add(1, Ordering::SeqCst);
        *ppv = this.cast();
    }
    S_OK
}

unsafe extern "system" fn factory_add_ref(this: *mut ClassFactory) -> u32 {
    if this.is_null() {
        return 0;
    }
    unsafe { (*this).refcount.fetch_add(1, Ordering::SeqCst) + 1 }
}

unsafe extern "system" fn factory_release_raw(this: *mut ClassFactory) -> u32 {
    if this.is_null() {
        return 0;
    }
    let previous = unsafe { (*this).refcount.fetch_sub(1, Ordering::SeqCst) };
    if previous == 1 {
        drop(unsafe { Box::from_raw(this) });
        0
    } else {
        previous - 1
    }
}

unsafe extern "system" fn factory_create_instance(
    _this: *mut ClassFactory,
    outer: *mut c_void,
    riid: *const GUID,
    result: *mut *mut c_void,
) -> HRESULT {
    if riid.is_null() || result.is_null() {
        return E_INVALIDARG;
    }
    unsafe { *result = ptr::null_mut() };
    if !outer.is_null() {
        return CLASS_E_NOAGGREGATION;
    }
    let iid = unsafe { *riid };
    if iid != IID_IUNKNOWN && iid != IID_IPLUGIN_AUTHENTICATOR {
        return E_NOINTERFACE;
    }
    let object = Box::into_raw(PluginAuthenticator::new());
    unsafe { *result = object.cast() };
    S_OK
}

unsafe extern "system" fn factory_lock_server(_this: *mut ClassFactory, _lock: i32) -> HRESULT {
    S_OK
}

pub fn run_com_server() -> Result<(), String> {
    unsafe {
        let init = win::CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED);
        if failed(init) {
            return Err(format!(
                "CoInitializeEx fehlgeschlagen: HRESULT 0x{:08X}",
                init as u32
            ));
        }
    }
    let factory = Box::into_raw(Box::new(ClassFactory {
        vtable: &CLASS_FACTORY_VTABLE,
        refcount: AtomicU32::new(1),
    }));
    let mut cookie = 0u32;
    let hr = unsafe {
        win::CoRegisterClassObject(
            &SAFEKY_PASSKEY_CLSID,
            factory.cast(),
            CLSCTX_LOCAL_SERVER,
            REGCLS_MULTIPLEUSE,
            &mut cookie,
        )
    };
    if failed(hr) {
        unsafe {
            factory_release_raw(factory);
            win::CoUninitialize();
        }
        return Err(format!(
            "CoRegisterClassObject fehlgeschlagen: HRESULT 0x{:08X}",
            hr as u32
        ));
    }
    let mut message: Msg = unsafe { std::mem::zeroed() };
    loop {
        let result = unsafe { win::GetMessageW(&mut message, ptr::null_mut(), 0, 0) };
        if result <= 0 {
            break;
        }
        unsafe {
            win::TranslateMessage(&message);
            win::DispatchMessageW(&message);
        }
    }
    unsafe {
        let _ = win::CoRevokeClassObject(cookie);
        factory_release_raw(factory);
        win::CoUninitialize();
    }
    Ok(())
}
