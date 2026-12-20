// SPDX-License-Identifier: GPL-3.0-or-later
//! Raw Windows FFI declarations for the Win32 WebAuthn plugin API
//! (`webauthn.dll`, dynamically resolved), COM activation and CNG signature
//! verification. All plugin function pointers are loaded lazily via
//! `GetProcAddress` because the SDK import library does not export the plugin
//! entry points yet.

#![allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]

use std::ffi::c_void;
use std::sync::OnceLock;

pub type HRESULT = i32;
pub type NTSTATUS = i32;

pub const S_OK: HRESULT = 0;
pub const E_FAIL: HRESULT = 0x8000_4005u32 as i32;
pub const E_INVALIDARG: HRESULT = 0x8007_0057u32 as i32;
pub const E_NOINTERFACE: HRESULT = 0x8000_4002u32 as i32;
pub const E_OUTOFMEMORY: HRESULT = 0x8007_000Eu32 as i32;
pub const NTE_DEVICE_NOT_FOUND: HRESULT = 0x8009_0035u32 as i32;
pub const CLASS_E_NOAGGREGATION: HRESULT = 0x8004_0110u32 as i32;
pub const NTE_BAD_SIGNATURE: HRESULT = 0x8009_0006u32 as i32;
pub const NTE_EXISTS: HRESULT = 0x8009_000Fu32 as i32;
pub const NTE_NOT_FOUND: HRESULT = 0x8009_0011u32 as i32;
pub const NTE_INVALID_PARAMETER: HRESULT = 0x8009_0027u32 as i32;
pub const NTE_NOT_SUPPORTED: HRESULT = 0x8009_0029u32 as i32;
pub const NTE_DEVICE_NOT_READY: HRESULT = 0x8009_0030u32 as i32;
pub const NTE_USER_CANCELLED: HRESULT = 0x8009_0036u32 as i32;

pub fn failed(hr: HRESULT) -> bool {
    hr < 0
}

pub fn hresult_from_win32(code: u32) -> HRESULT {
    (0x8007_0000u32 | (code & 0xFFFF)) as i32
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GUID {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl GUID {
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }

    pub fn to_registry_string(self) -> String {
        format!(
            "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7]
        )
    }

    #[cfg(test)]
    pub fn as_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.data1.to_le_bytes());
        out[4..6].copy_from_slice(&self.data2.to_le_bytes());
        out[6..8].copy_from_slice(&self.data3.to_le_bytes());
        out[8..16].copy_from_slice(&self.data4);
        out
    }
}

/// Safeky Windows Passkey Provider COM class (keep in sync with
/// `apps/desktop/windows/AppxManifest.xml`).
pub const SAFEKY_PASSKEY_CLSID: GUID = GUID::new(
    0xb0f6_a2e8,
    0x3c5d,
    0x4a97,
    [0x9e, 0x1f, 0x6d, 0x4b, 0x8c, 0x2a, 0x7f, 0x10],
);
pub const IID_IUNKNOWN: GUID = GUID::new(0x0000_0000, 0x0000, 0x0000, [0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]);
pub const IID_ICLASS_FACTORY: GUID = GUID::new(0x0000_0001, 0x0000, 0x0000, [0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]);
pub const IID_IPLUGIN_AUTHENTICATOR: GUID = GUID::new(
    0xd26b_cf6f,
    0xb54c,
    0x43ff,
    [0x9f, 0x06, 0xd5, 0xbf, 0x14, 0x86, 0x25, 0xf7],
);

pub const WEBAUTHN_PLUGIN_REQUEST_TYPE_CTAP2_CBOR: u32 = 1;
pub const PLUGIN_LOCKED: i32 = 0;
pub const PLUGIN_UNLOCKED: i32 = 1;
pub const CLSCTX_LOCAL_SERVER: u32 = 0x4;
pub const REGCLS_MULTIPLEUSE: u32 = 0x1;
pub const COINIT_MULTITHREADED: u32 = 0x0;

#[repr(C)]
pub struct PluginOperationRequest {
    pub hwnd: *mut c_void,
    pub transaction_id: GUID,
    pub cb_request_signature: u32,
    pub pb_request_signature: *mut u8,
    pub request_type: u32,
    pub cb_encoded_request: u32,
    pub pb_encoded_request: *mut u8,
}

#[repr(C)]
pub struct PluginOperationResponse {
    pub cb_encoded_response: u32,
    pub pb_encoded_response: *mut u8,
}

#[repr(C)]
pub struct PluginCancelOperationRequest {
    pub transaction_id: GUID,
    pub cb_request_signature: u32,
    pub pb_request_signature: *mut u8,
}

#[repr(C)]
pub struct PluginUserVerificationRequest {
    pub hwnd: *mut c_void,
    pub rguid_transaction_id: *const GUID,
    pub pwsz_username: *const u16,
    pub pwsz_display_hint: *const u16,
}

#[repr(C)]
pub struct PluginAddAuthenticatorOptions {
    pub authenticator_name: *const u16,
    pub rclsid: *const GUID,
    pub plugin_rp_id: *const u16,
    pub light_theme_logo_svg: *const u16,
    pub dark_theme_logo_svg: *const u16,
    pub cb_authenticator_info: u32,
    pub pb_authenticator_info: *const u8,
    pub c_supported_rp_ids: u32,
    pub ppwsz_supported_rp_ids: *const *const u16,
}

#[repr(C)]
pub struct PluginAddAuthenticatorResponse {
    pub cb_op_sign_pub_key: u32,
    pub pb_op_sign_pub_key: *mut u8,
}

#[repr(C)]
pub struct PluginUpdateAuthenticatorDetails {
    pub authenticator_name: *const u16,
    pub rclsid: *const GUID,
    pub rclsid_new: *const GUID,
    pub light_theme_logo_svg: *const u16,
    pub dark_theme_logo_svg: *const u16,
    pub cb_authenticator_info: u32,
    pub pb_authenticator_info: *const u8,
    pub c_supported_rp_ids: u32,
    pub ppwsz_supported_rp_ids: *const *const u16,
}

#[repr(C)]
pub struct PluginCredentialDetails {
    pub cb_credential_id: u32,
    pub pb_credential_id: *const u8,
    pub pwsz_rp_id: *const u16,
    pub pwsz_rp_name: *const u16,
    pub cb_user_id: u32,
    pub pb_user_id: *const u8,
    pub pwsz_user_name: *const u16,
    pub pwsz_user_display_name: *const u16,
}

#[repr(C)]
pub struct BcryptPkcs1PaddingInfo {
    pub alg_id: *const u16,
}

#[repr(C)]
pub struct Msg {
    pub hwnd: *mut c_void,
    pub message: u32,
    pub w_param: usize,
    pub l_param: isize,
    pub time: u32,
    pub pt_x: i32,
    pub pt_y: i32,
    pub l_private: u32,
}

pub type FnAddAuthenticator = unsafe extern "system" fn(
    *const PluginAddAuthenticatorOptions,
    *mut *mut PluginAddAuthenticatorResponse,
) -> HRESULT;
pub type FnFreeAddAuthenticator = unsafe extern "system" fn(*mut PluginAddAuthenticatorResponse);
pub type FnGetAuthenticatorState =
    unsafe extern "system" fn(*const GUID, *mut i32) -> HRESULT;
pub type FnRemoveAuthenticator = unsafe extern "system" fn(*const GUID) -> HRESULT;
pub type FnUpdateAuthenticatorDetails =
    unsafe extern "system" fn(*const PluginUpdateAuthenticatorDetails) -> HRESULT;
pub type FnAddCredentials =
    unsafe extern "system" fn(*const GUID, u32, *const PluginCredentialDetails) -> HRESULT;
pub type FnRemoveAllCredentials = unsafe extern "system" fn(*const GUID) -> HRESULT;
pub type FnPerformUserVerification = unsafe extern "system" fn(
    *const PluginUserVerificationRequest,
    *mut u32,
    *mut *mut u8,
) -> HRESULT;
pub type FnFreeUserVerificationResponse = unsafe extern "system" fn(*mut u8);
pub type FnGetPublicKey =
    unsafe extern "system" fn(*const GUID, *mut u32, *mut *mut u8) -> HRESULT;
pub type FnFreePublicKeyResponse = unsafe extern "system" fn(*mut u8);

pub struct WeBauthnApi {
    pub plugin_add_authenticator: FnAddAuthenticator,
    pub plugin_free_add_authenticator_response: FnFreeAddAuthenticator,
    pub plugin_get_authenticator_state: FnGetAuthenticatorState,
    pub plugin_remove_authenticator: FnRemoveAuthenticator,
    pub plugin_update_authenticator_details: FnUpdateAuthenticatorDetails,
    pub plugin_add_credentials: FnAddCredentials,
    pub plugin_remove_all_credentials: FnRemoveAllCredentials,
    pub plugin_perform_user_verification: FnPerformUserVerification,
    pub plugin_free_user_verification_response: FnFreeUserVerificationResponse,
    pub plugin_get_operation_signing_public_key: FnGetPublicKey,
    pub plugin_get_user_verification_public_key: FnGetPublicKey,
    pub plugin_free_public_key_response: FnFreePublicKeyResponse,
}

// The function pointers come from a process-lifetime DLL and are immutable.
unsafe impl Send for WeBauthnApi {}
unsafe impl Sync for WeBauthnApi {}

pub fn webauthn_api() -> Option<&'static WeBauthnApi> {
    static API: OnceLock<Option<WeBauthnApi>> = OnceLock::new();
    API.get_or_init(|| unsafe { load_webauthn_api() }).as_ref()
}

unsafe fn load_proc<T: Copy>(module: *mut c_void, name: &[u8]) -> Option<T> {
    debug_assert_eq!(*name.last().unwrap_or(&0), 0);
    let address = unsafe { GetProcAddress(module, name.as_ptr().cast()) };
    if address.is_null() {
        return None;
    }
    debug_assert_eq!(
        std::mem::size_of::<T>(),
        std::mem::size_of::<*const c_void>()
    );
    Some(unsafe { std::mem::transmute_copy(&address) })
}

unsafe fn load_webauthn_api() -> Option<WeBauthnApi> {
    let module_name: Vec<u16> = "webauthn.dll\0".encode_utf16().collect();
    let module = unsafe { LoadLibraryW(module_name.as_ptr()) };
    if module.is_null() {
        return None;
    }
    Some(WeBauthnApi {
        plugin_add_authenticator: unsafe { load_proc(module, b"WebAuthNPluginAddAuthenticator\0")? },
        plugin_free_add_authenticator_response: unsafe {
            load_proc(module, b"WebAuthNPluginFreeAddAuthenticatorResponse\0")?
        },
        plugin_get_authenticator_state: unsafe {
            load_proc(module, b"WebAuthNPluginGetAuthenticatorState\0")?
        },
        plugin_remove_authenticator: unsafe {
            load_proc(module, b"WebAuthNPluginRemoveAuthenticator\0")?
        },
        plugin_update_authenticator_details: unsafe {
            load_proc(module, b"WebAuthNPluginUpdateAuthenticatorDetails\0")?
        },
        plugin_add_credentials: unsafe {
            load_proc(module, b"WebAuthNPluginAuthenticatorAddCredentials\0")?
        },
        plugin_remove_all_credentials: unsafe {
            load_proc(module, b"WebAuthNPluginAuthenticatorRemoveAllCredentials\0")?
        },
        plugin_perform_user_verification: unsafe {
            load_proc(module, b"WebAuthNPluginPerformUserVerification\0")?
        },
        plugin_free_user_verification_response: unsafe {
            load_proc(module, b"WebAuthNPluginFreeUserVerificationResponse\0")?
        },
        plugin_get_operation_signing_public_key: unsafe {
            load_proc(module, b"WebAuthNPluginGetOperationSigningPublicKey\0")?
        },
        plugin_get_user_verification_public_key: unsafe {
            load_proc(module, b"WebAuthNPluginGetUserVerificationPublicKey\0")?
        },
        plugin_free_public_key_response: unsafe {
            load_proc(module, b"WebAuthNPluginFreePublicKeyResponse\0")?
        },
    })
}

/// Verify a platform-provided signature over `data` using a CNG
/// `BCRYPT_PUBLIC_KEY_BLOB` (RSA PKCS#1/SHA-256 or ECDSA). Mirrors the
/// verification helper from Microsoft's PasskeyManager sample.
pub fn verify_cng_signature(public_key_blob: &[u8], data: &[u8], signature: &[u8]) -> bool {
    if public_key_blob.len() < 24 || signature.is_empty() {
        return false;
    }
    unsafe {
        let mut provider = 0;
        if failed(NCryptOpenStorageProvider(&mut provider, std::ptr::null(), 0)) {
            return false;
        }
        let blob_type: Vec<u16> = "PUBLICBLOB\0".encode_utf16().collect();
        let mut key = 0;
        let import_status = NCryptImportKey(
            provider,
            0,
            blob_type.as_ptr(),
            std::ptr::null_mut(),
            &mut key,
            public_key_blob.as_ptr(),
            public_key_blob.len() as u32,
            0,
        );
        if failed(import_status) {
            NCryptFreeObject(provider);
            return false;
        }
        let alg_name: Vec<u16> = "SHA256\0".encode_utf16().collect();
        let mut hash_alg = 0;
        let ok = !failed(BCryptOpenAlgorithmProvider(
            &mut hash_alg,
            alg_name.as_ptr(),
            std::ptr::null(),
            0,
        ));
        if !ok {
            NCryptFreeObject(key);
            NCryptFreeObject(provider);
            return false;
        }
        let mut hash = [0u8; 32];
        let hash_status = BCryptHash(
            hash_alg,
            std::ptr::null_mut(),
            0,
            data.as_ptr() as *mut u8,
            data.len() as u32,
            hash.as_mut_ptr(),
            hash.len() as u32,
        );
        let _ = BCryptCloseAlgorithmProvider(hash_alg, 0);
        if failed(hash_status) {
            NCryptFreeObject(key);
            NCryptFreeObject(provider);
            return false;
        }

        let magic = u32::from_le_bytes([
            public_key_blob[0],
            public_key_blob[1],
            public_key_blob[2],
            public_key_blob[3],
        ]);
        let rsa_magic = 0x3141_5352u32; // BCRYPT_RSAPUBLIC_MAGIC
        let padding = BcryptPkcs1PaddingInfo {
            alg_id: alg_name.as_ptr(),
        };
        let (padding_ptr, flags) = if magic == rsa_magic {
            (
                (&padding as *const BcryptPkcs1PaddingInfo).cast::<c_void>() as *mut c_void,
                0x2u32,
            )
        } else {
            (std::ptr::null_mut(), 0u32)
        };
        let result = NCryptVerifySignature(
            key,
            padding_ptr,
            hash.as_mut_ptr(),
            hash.len() as u32,
            signature.as_ptr() as *mut u8,
            signature.len() as u32,
            flags,
        );
        NCryptFreeObject(key);
        NCryptFreeObject(provider);
        result >= 0
    }
}

pub fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn is_success(hr: HRESULT) -> bool {
    hr >= 0
}

#[link(name = "kernel32")]
unsafe extern "system" {
    pub fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
    pub fn GetProcAddress(module: *mut c_void, proc_name: *const i8) -> *const c_void;
}

#[link(name = "user32")]
unsafe extern "system" {
    pub fn GetMessageW(msg: *mut Msg, hwnd: *mut c_void, min: u32, max: u32) -> i32;
    pub fn TranslateMessage(msg: *const Msg) -> i32;
    pub fn DispatchMessageW(msg: *const Msg) -> isize;
}

#[link(name = "ole32")]
unsafe extern "system" {
    pub fn CoInitializeEx(reserved: *mut c_void, co_init: u32) -> HRESULT;
    pub fn CoUninitialize();
    pub fn CoRegisterClassObject(
        rclsid: *const GUID,
        unknown: *mut c_void,
        context: u32,
        flags: u32,
        register: *mut u32,
    ) -> HRESULT;
    pub fn CoRevokeClassObject(register: u32) -> HRESULT;
    pub fn CoTaskMemAlloc(size: usize) -> *mut c_void;
}

#[link(name = "ncrypt")]
unsafe extern "system" {
    fn NCryptOpenStorageProvider(
        provider: *mut usize,
        provider_name: *const u16,
        flags: u32,
    ) -> NTSTATUS;
    fn NCryptImportKey(
        provider: usize,
        import_key: usize,
        blob_type: *const u16,
        parameter_list: *mut c_void,
        key: *mut usize,
        data: *const u8,
        data_len: u32,
        flags: u32,
    ) -> NTSTATUS;
    fn NCryptVerifySignature(
        key: usize,
        padding_info: *mut c_void,
        hash: *mut u8,
        hash_len: u32,
        signature: *mut u8,
        signature_len: u32,
        flags: u32,
    ) -> NTSTATUS;
    fn NCryptFreeObject(object: usize) -> NTSTATUS;
}

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptOpenAlgorithmProvider(
        algorithm: *mut usize,
        alg_id: *const u16,
        implementation: *const u16,
        flags: u32,
    ) -> NTSTATUS;
    fn BCryptHash(
        algorithm: usize,
        secret: *mut u8,
        secret_len: u32,
        input: *mut u8,
        input_len: u32,
        output: *mut u8,
        output_len: u32,
    ) -> NTSTATUS;
    fn BCryptCloseAlgorithmProvider(algorithm: usize, flags: u32) -> NTSTATUS;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    pub fn RegCreateKeyExW(
        key: usize,
        sub_key: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        sam_desired: u32,
        security_attributes: *mut c_void,
        result: *mut usize,
        disposition: *mut u32,
    ) -> i32;
    pub fn RegSetValueExW(
        key: usize,
        value_name: *const u16,
        reserved: u32,
        value_type: u32,
        data: *const u8,
        data_len: u32,
    ) -> i32;
    pub fn RegCloseKey(key: usize) -> i32;
}

pub const HKEY_CURRENT_USER: usize = 0x8000_0001usize;
pub const KEY_WRITE: u32 = 0x20006;
pub const REG_SZ: u32 = 1;
