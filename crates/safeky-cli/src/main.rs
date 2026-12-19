// SPDX-License-Identifier: GPL-3.0-or-later
//! Minimal command-line client for the Safeky M1 local vault.
//!
//! Status: M1 development tool. It is intentionally small and only covers
//! local single-file vaults. Interactive passphrase prompts use hidden input
//! via `rpassword`; never pass secrets on the command line.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use safeky_crypto::aead::SymmetricKey;
use safeky_crypto::kdf::Argon2Params;
use safeky_model::{AttachmentRef, Item, ItemId, ItemKind, LoginData, Passkey, Totp};
use safeky_p2p::{DeviceIdentity, DeviceStatus, SyncNode};
use safeky_p2p_iroh::{
    DiscoveryMode, EndpointAddr, EndpointConfig, EndpointId, IrohSyncNode, PairingInvite,
    PendingJoiner,
};
use safeky_vault::{RecoveryCode, UnlockedVault, VaultFile, VaultId};
use rusqlite::Connection;

type CliResult<T> = Result<T, Box<dyn Error>>;

const HELP: &str = "\
Safeky CLI (M1 local vault draft)

VERWENDUNG:
  safeky init <vault.safeky> [--name <name>]
  safeky add-login <vault.safeky> --title <titel> --username <name> [--url <url>] [--notes <text>]
  safeky add-note <vault.safeky> --title <titel> [--notes <text>]
  safeky list <vault.safeky>
  safeky show <vault.safeky> <item-id>
  safeky totp <vault.safeky> <item-id>
  safeky delete <vault.safeky> <item-id>
  safeky import <vault.safeky> <datei> --format bitwarden-json|csv|kdbx|1pux [--keyfile <datei>]
  safeky export <vault.safeky> <ziel> --format bitwarden-json|csv
  safeky reset-passphrase <vault.safeky>

SYNC (Entwurf, M3, experimentell):
  safeky sync-init <vault.safeky> <sync.db> [--device-name <name>]
  safeky sync-invite <vault.safeky> <sync.db> <einladung.txt> [--relay <url[,url...]>]
  safeky sync-join <new-vault.safeky> <sync.db> <einladung.txt> [--name <vaultname>] [--device-name <name>] [--relay <url[,url...]>]
  safeky sync-now <vault.safeky> <sync.db> --peer <endpoint-id> [--addr <ip:port>] [--relay <url[,url...]>]
  safeky devices <vault.safeky> <sync.db>
  safeky revoke <vault.safeky> <sync.db> <device-id>
  safeky help

HINWEISE:
  - Passphrasen und das Login-Passwort werden verdeckt abgefragt.
  - Der Recovery-Code wird bei `init` einmal angezeigt und sollte sicher
    aufbewahrt werden; er kann die Passphrase nicht ersetzen, aber den Vault
    mit `reset-passphrase` wieder entsperrbar machen.
  - Dies ist ein Entwicklungswerkzeug (M1), keine fertige Endnutzer-CLI.
";

fn main() {
    if let Err(error) = run() {
        eprintln!("Fehler: {error}");
        std::process::exit(1);
    }
}

fn run() -> CliResult<()> {
    let mut args = std::env::args().skip(1);
    let Some(command) = args.next() else {
        print!("{HELP}");
        return Ok(());
    };
    match command.as_str() {
        "help" | "--help" | "-h" => {
            print!("{HELP}");
            Ok(())
        }
        "init" => cmd_init(args.collect()),
        "add-login" => cmd_add_login(args.collect()),
        "add-note" => cmd_add_note(args.collect()),
        "list" => cmd_list(args.collect()),
        "show" => cmd_show(args.collect()),
        "totp" => cmd_totp(args.collect()),
        "delete" => cmd_delete(args.collect()),
        "import" => cmd_import(args.collect()),
        "export" => cmd_export(args.collect()),
        "reset-passphrase" => cmd_reset_passphrase(args.collect()),
        "sync-init" => cmd_sync_init(args.collect()),
        "sync-invite" => cmd_sync_invite(args.collect()),
        "sync-join" => cmd_sync_join(args.collect()),
        "sync-now" => cmd_sync_now(args.collect()),
        "devices" => cmd_devices(args.collect()),
        "revoke" => cmd_revoke(args.collect()),
        other => Err(format!("unbekannter Befehl {other:?}; siehe `safeky help`").into()),
    }
}

// ---------------------------------------------------------------------------
// Argument parsing helpers
// ---------------------------------------------------------------------------

struct Parsed {
    positionals: Vec<String>,
    flags: BTreeMap<String, String>,
}

fn parse_args(args: Vec<String>, allowed_flags: &[&str]) -> CliResult<Parsed> {
    let mut positionals = Vec::new();
    let mut flags = BTreeMap::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if let Some(flag) = arg.strip_prefix("--") {
            let (name, value) = match flag.split_once('=') {
                Some((name, value)) => (name.to_owned(), value.to_owned()),
                None => {
                    index += 1;
                    let value = args
                        .get(index)
                        .ok_or_else(|| format!("Wert fehlt für --{flag}"))?;
                    (flag.to_owned(), value.clone())
                }
            };
            if !allowed_flags.contains(&name.as_str()) {
                return Err(format!("unbekannte Option --{name}").into());
            }
            if flags.insert(name.clone(), value).is_some() {
                return Err(format!("Option --{name} mehrfach angegeben").into());
            }
        } else {
            positionals.push(arg.clone());
        }
        index += 1;
    }
    Ok(Parsed { positionals, flags })
}

fn flag<'a>(parsed: &'a Parsed, name: &str) -> Option<&'a str> {
    parsed.flags.get(name).map(String::as_str)
}

fn required_flag<'a>(parsed: &'a Parsed, name: &str) -> CliResult<&'a str> {
    flag(parsed, name).ok_or_else(|| format!("Pflichtoption --{name} fehlt").into())
}

fn vault_path(parsed: &Parsed) -> CliResult<PathBuf> {
    let Some(path) = parsed.positionals.first() else {
        return Err("Vault-Dateipfad fehlt".into());
    };
    if parsed.positionals.len() > 1 {
        return Err("zu viele Positionsargumente".into());
    }
    Ok(PathBuf::from(path))
}

// ---------------------------------------------------------------------------
// Prompt and I/O helpers
// ---------------------------------------------------------------------------

fn prompt_existing(prompt: &str) -> CliResult<String> {
    let value = rpassword::prompt_password(format!("{prompt}: "))?;
    if value.is_empty() {
        return Err("Passphrase darf nicht leer sein".into());
    }
    Ok(value)
}

fn prompt_new_passphrase() -> CliResult<String> {
    loop {
        let first = rpassword::prompt_password("Neue Passphrase (mind. 12 Zeichen): ")?;
        if first.chars().count() < 12 {
            eprintln!("Die Passphrase muss mindestens 12 Zeichen lang sein.");
            continue;
        }
        let second = rpassword::prompt_password("Passphrase wiederholen: ")?;
        if first != second {
            eprintln!("Die Passphrasen stimmen nicht überein.");
            continue;
        }
        return Ok(first);
    }
}

fn load_vault(path: &PathBuf) -> CliResult<VaultFile> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(VaultFile::from_bytes(&bytes)?)
}

fn save_vault(path: &PathBuf, file: &VaultFile) -> CliResult<()> {
    let bytes = file.to_bytes()?;
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    fs::write(&tmp, bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    if path.exists() {
        // std::fs::rename does not overwrite an existing file on Windows.
        #[cfg(windows)]
        fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

fn unlock_vault(path: &PathBuf) -> CliResult<UnlockedVault> {
    let file = load_vault(path)?;
    let passphrase = prompt_existing("Passphrase")?;
    let unlocked = file.unlock(passphrase.as_bytes()).map_err(|err| {
        format!(
            "Vault konnte nicht entsperrt werden (Passphrase falsch oder Datei beschädigt): {err}"
        )
    })?;
    Ok(unlocked)
}

fn save_unlocked(path: &PathBuf, unlocked: &UnlockedVault) -> CliResult<()> {
    let sealed = unlocked.seal()?;
    save_vault(path, &sealed)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn parse_item_id(text: &str) -> CliResult<ItemId> {
    let bytes = text.as_bytes();
    if bytes.len() != 32 {
        return Err("Item-ID muss aus 32 Hex-Zeichen bestehen".into());
    }
    let mut id = [0u8; 16];
    for (index, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk)?;
        id[index] =
            u8::from_str_radix(pair, 16).map_err(|_| "Item-ID enthält ungültige Hex-Zeichen")?;
    }
    Ok(ItemId::from_bytes(id))
}

fn item_kind_label(item: &Item) -> &'static str {
    match item.kind {
        ItemKind::Login(_) => "login",
        ItemKind::SecureNote => "secure_note",
        ItemKind::Card(_) => "card",
        ItemKind::Identity(_) => "identity",
    }
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

fn cmd_init(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &["name"])?;
    let path = vault_path(&parsed)?;
    if path.exists() {
        return Err(format!("{} existiert bereits", path.display()).into());
    }
    let name = flag(&parsed, "name").unwrap_or("Safeky Vault");
    let passphrase = prompt_new_passphrase()?;
    let (file, recovery) =
        VaultFile::create(passphrase.as_bytes(), name, Argon2Params::calibrated())?;
    save_vault(&path, &file)?;
    println!("Vault erstellt: {}", path.display());
    println!("Vault-ID: {}", hex(file.vault_id().as_bytes()));
    println!("Recovery-Code (einmalig sicher aufbewahren):");
    println!("  {}", recovery.encode());
    Ok(())
}

fn cmd_add_login(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &["title", "username", "url", "notes"])?;
    let path = vault_path(&parsed)?;
    let title = required_flag(&parsed, "title")?.to_owned();
    let username = required_flag(&parsed, "username")?.to_owned();
    let url = flag(&parsed, "url").map(str::to_owned);
    let notes = flag(&parsed, "notes").unwrap_or("").to_owned();

    let mut unlocked = unlock_vault(&path)?;
    let password = rpassword::prompt_password("Passwort für den Eintrag: ")?;
    if password.is_empty() {
        return Err("Das Eintrags-Passwort darf nicht leer sein".into());
    }
    let now = now_secs();
    let id = ItemId::from_bytes(safeky_crypto::random_array::<16>()?);
    let item = Item {
        id,
        title,
        folder_id: None,
        favorite: false,
        notes,
        tags: Vec::new(),
        created_at: now,
        updated_at: now,
        kind: ItemKind::Login(LoginData {
            username,
            password,
            urls: url.into_iter().collect(),
            totp: None,
            passkeys: Vec::new(),
            password_history: Vec::new(),
        }),
        custom_fields: Vec::new(),
        attachments: Vec::new(),
    };
    unlocked.add_item(item)?;
    save_unlocked(&path, &unlocked)?;
    println!("Eintrag hinzugefügt: {}", hex(id.as_bytes()));
    Ok(())
}

fn cmd_add_note(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &["title", "notes"])?;
    let path = vault_path(&parsed)?;
    let title = required_flag(&parsed, "title")?.to_owned();
    let notes = flag(&parsed, "notes").unwrap_or("").to_owned();

    let mut unlocked = unlock_vault(&path)?;
    let now = now_secs();
    let id = ItemId::from_bytes(safeky_crypto::random_array::<16>()?);
    let item = Item {
        id,
        title,
        folder_id: None,
        favorite: false,
        notes,
        tags: Vec::new(),
        created_at: now,
        updated_at: now,
        kind: ItemKind::SecureNote,
        custom_fields: Vec::new(),
        attachments: Vec::new(),
    };
    unlocked.add_item(item)?;
    save_unlocked(&path, &unlocked)?;
    println!("Notiz hinzugefügt: {}", hex(id.as_bytes()));
    Ok(())
}

fn cmd_list(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &[])?;
    let path = vault_path(&parsed)?;
    let unlocked = unlock_vault(&path)?;
    println!("Vault: {}", unlocked.name());
    println!("Vault-ID: {}", hex(unlocked.vault_id().as_bytes()));
    println!("Einträge: {}", unlocked.items().count());
    for item in unlocked.items() {
        println!(
            "{}  {:<11}  {}",
            hex(item.id.as_bytes()),
            item_kind_label(item),
            item.title
        );
    }
    Ok(())
}

fn cmd_show(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &[])?;
    if parsed.positionals.len() != 2 {
        return Err("Verwendung: safeky show <vault.safeky> <item-id>".into());
    }
    let path = PathBuf::from(&parsed.positionals[0]);
    let id = parse_item_id(&parsed.positionals[1])?;
    let unlocked = unlock_vault(&path)?;
    let Some(item) = unlocked.get_item(&id) else {
        return Err("Eintrag nicht gefunden".into());
    };
    print_item(item);
    Ok(())
}

fn cmd_totp(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &[])?;
    if parsed.positionals.len() != 2 {
        return Err("Verwendung: safeky totp <vault.safeky> <item-id>".into());
    }
    let path = PathBuf::from(&parsed.positionals[0]);
    let id = parse_item_id(&parsed.positionals[1])?;
    let unlocked = unlock_vault(&path)?;
    let Some(item) = unlocked.get_item(&id) else {
        return Err("Eintrag nicht gefunden".into());
    };
    let ItemKind::Login(login) = &item.kind else {
        return Err("Eintrag ist kein Login und enthält kein TOTP".into());
    };
    let Some(totp) = &login.totp else {
        return Err("Eintrag enthält kein TOTP".into());
    };
    let now = now_secs();
    let code = safeky_otp::totp_at(totp, now)?;
    let remaining = safeky_otp::seconds_remaining(totp, now)?;
    println!("TOTP: {code} (noch {remaining} s gültig)");
    Ok(())
}

fn print_item(item: &Item) {
    println!("ID: {}", hex(item.id.as_bytes()));
    println!("Titel: {}", item.title);
    println!("Typ: {}", item_kind_label(item));
    println!("Favorit: {}", if item.favorite { "ja" } else { "nein" });
    if let Some(folder) = item.folder_id {
        println!("Ordner-ID: {}", hex(folder.as_bytes()));
    }
    println!("Notizen: {}", item.notes);
    if !item.tags.is_empty() {
        println!("Tags: {}", item.tags.join(", "));
    }
    match &item.kind {
        ItemKind::Login(login) => {
            println!("Benutzername: {}", login.username);
            println!("Passwort: {}", login.password);
            for url in &login.urls {
                println!("URL: {url}");
            }
            if let Some(totp) = &login.totp {
                print_totp(totp);
            }
            for passkey in &login.passkeys {
                print_passkey(passkey);
            }
            println!(
                "Passwort-Historie: {} Einträge",
                login.password_history.len()
            );
        }
        ItemKind::SecureNote => {}
        ItemKind::Card(card) => {
            println!("Karteninhaber: {}", card.cardholder_name);
            println!("Kartennummer: {}", card.number);
            println!("Ablauf: {:02}/{}", card.expiry_month, card.expiry_year);
            println!("CVV: {}", card.cvv);
        }
        ItemKind::Identity(identity) => {
            println!("Name: {} {}", identity.first_name, identity.last_name);
            println!("E-Mail: {}", identity.email);
            println!("Telefon: {}", identity.phone);
        }
    }
    for field in &item.custom_fields {
        println!(
            "Benutzerdefiniert: {} = {}{}",
            field.name,
            field.value,
            if field.hidden { " (verborgen)" } else { "" }
        );
    }
    for attachment in &item.attachments {
        print_attachment(attachment);
    }
}

fn print_totp(totp: &Totp) {
    println!(
        "TOTP: {} Ziffern, {} s, Algorithmus {:?}, Secret {}",
        totp.digits,
        totp.period,
        totp.algorithm,
        hex(&totp.secret)
    );
    if let Some(issuer) = &totp.issuer {
        println!("TOTP-Aussteller: {issuer}");
    }
    if let Some(account) = &totp.account {
        println!("TOTP-Konto: {account}");
    }
}

fn print_passkey(passkey: &Passkey) {
    println!(
        "Passkey: RP-ID {}, Benutzername {}, Algorithmus {}, Sign-Counter {}",
        passkey.rp_id,
        passkey.username.as_deref().unwrap_or("-"),
        passkey.algorithm,
        passkey.sign_count
    );
}

fn print_attachment(attachment: &AttachmentRef) {
    println!(
        "Anhang: {} ({} Bytes, ID {})",
        attachment.name,
        attachment.size_bytes,
        hex(attachment.id.as_bytes())
    );
}

fn cmd_delete(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &[])?;
    if parsed.positionals.len() != 2 {
        return Err("Verwendung: safeky delete <vault.safeky> <item-id>".into());
    }
    let path = PathBuf::from(&parsed.positionals[0]);
    let id = parse_item_id(&parsed.positionals[1])?;
    let mut unlocked = unlock_vault(&path)?;
    if unlocked.delete_item(&id).is_none() {
        return Err("Eintrag nicht gefunden".into());
    }
    save_unlocked(&path, &unlocked)?;
    println!("Eintrag gelöscht: {}", hex(id.as_bytes()));
    Ok(())
}

fn cmd_import(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &["format", "keyfile"])?;
    if parsed.positionals.len() != 2 {
        return Err(
            "Verwendung: safeky import <vault.safeky> <datei> --format bitwarden-json|csv|kdbx|1pux [--keyfile <datei>]".into(),
        );
    }
    let vault_path = PathBuf::from(&parsed.positionals[0]);
    let import_path = PathBuf::from(&parsed.positionals[1]);
    let format = required_flag(&parsed, "format")?;
    let metadata =
        fs::metadata(&import_path).map_err(|e| format!("{}: {e}", import_path.display()))?;
    if metadata.len() > safeky_import::MAX_IMPORT_FILE_BYTES {
        return Err("Importdatei ist zu groß (max. 320 MiB)".into());
    }
    let input = fs::read(&import_path).map_err(|e| format!("{}: {e}", import_path.display()))?;
    let now = now_secs();
    let result = match format {
        "bitwarden-json" => {
            let password = rpassword::prompt_password(
                "Bitwarden-Export-Passwort (leer lassen bei unverschlüsseltem JSON): ",
            )?;
            let password = if password.is_empty() {
                None
            } else {
                Some(password)
            };
            safeky_import::import_bitwarden_json_with_password(&input, password.as_deref(), now)?
        }
        "csv" => safeky_import::import_csv(&input, now)?,
        "1pux" => safeky_import::import_onepux(&input, now)?,
        "kdbx" => {
            let keyfile = match flag(&parsed, "keyfile") {
                Some(path) => Some(fs::read(path).map_err(|e| format!("{path}: {e}"))?),
                None => None,
            };
            let password = rpassword::prompt_password(
                "KDBX-Passwort (leer lassen, falls nur Keyfile verwendet wird): ",
            )?;
            let password = if password.is_empty() {
                None
            } else {
                Some(password)
            };
            if password.is_none() && keyfile.is_none() {
                return Err("KDBX-Import benötigt ein Passwort oder --keyfile".into());
            }
            safeky_import::import_kdbx(&input, password.as_deref(), keyfile.as_deref(), now)?
        }
        other => {
            return Err(format!(
                "unbekanntes Importformat {other:?}; unterstützt: bitwarden-json, csv, kdbx, 1pux"
            )
            .into());
        }
    };

    let mut unlocked = unlock_vault(&vault_path)?;
    let folder_count = result.folders.len();
    for folder in result.folders {
        if let Err(err) = unlocked.add_folder(folder) {
            eprintln!("Warnung: Ordner übersprungen: {err}");
        }
    }
    let mut imported_items = 0usize;
    for item in result.items {
        match unlocked.add_item(item) {
            Ok(()) => imported_items += 1,
            Err(err) => eprintln!("Warnung: Eintrag übersprungen: {err}"),
        }
    }
    let attachment_count = result.attachments.len();
    for attachment in result.attachments {
        unlocked.put_attachment(attachment.id, attachment.bytes);
    }
    save_unlocked(&vault_path, &unlocked)?;
    println!(
        "Import abgeschlossen: {imported_items} Einträge, {folder_count} Ordner, {attachment_count} Anhänge, {} Warnungen",
        result.warnings.len()
    );
    for warning in result.warnings {
        eprintln!("Warnung: {warning}");
    }
    Ok(())
}

fn cmd_export(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &["format"])?;
    if parsed.positionals.len() != 2 {
        return Err(
            "Verwendung: safeky export <vault.safeky> <ziel> --format bitwarden-json|csv".into(),
        );
    }
    let vault_path = PathBuf::from(&parsed.positionals[0]);
    let target = PathBuf::from(&parsed.positionals[1]);
    let format = required_flag(&parsed, "format")?;
    let unlocked = unlock_vault(&vault_path)?;
    let items: Vec<_> = unlocked.items().cloned().collect();
    let folders: Vec<_> = unlocked.folders().cloned().collect();
    let output = match format {
        "bitwarden-json" => safeky_export::export_bitwarden_json(&items, &folders)?,
        "csv" => safeky_export::export_csv(&items, &folders)?,
        other => {
            return Err(format!(
                "unbekanntes Exportformat {other:?}; unterstützt: bitwarden-json, csv"
            )
            .into());
        }
    };
    fs::write(&target, &output.bytes).map_err(|e| format!("{}: {e}", target.display()))?;
    eprintln!(
        "WARNUNG: {} enthält Klartext-Geheimnisse. Nach dem Umzug sicher löschen und nicht in Backups oder Cloud-Speicher liegen lassen.",
        target.display()
    );
    println!(
        "Export geschrieben: {} ({} Bytes)",
        target.display(),
        output.bytes.len()
    );
    for warning in output.warnings {
        eprintln!("Warnung: {warning}");
    }
    Ok(())
}

fn cmd_reset_passphrase(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &[])?;
    let path = vault_path(&parsed)?;
    let file = load_vault(&path)?;
    let recovery_input = rpassword::prompt_password("Recovery-Code: ")?;
    let recovery = RecoveryCode::parse(&recovery_input)
        .map_err(|_| "Recovery-Code ist ungültig (Format oder Prüfsumme)")?;
    let mut unlocked = file.unlock_with_recovery(&recovery).map_err(|err| {
        format!("Vault konnte mit dem Recovery-Code nicht entsperrt werden: {err}")
    })?;
    let new_passphrase = prompt_new_passphrase()?;
    unlocked.change_passphrase(new_passphrase.as_bytes(), Argon2Params::calibrated())?;
    save_unlocked(&path, &unlocked)?;
    println!("Passphrase wurde neu gesetzt. Der Recovery-Code bleibt gültig.");
    Ok(())
}

// ---------------------------------------------------------------------------
// Sync commands (M3 draft)
// ---------------------------------------------------------------------------

struct SyncContext {
    unlocked: UnlockedVault,
    node: SyncNode,
    conn: Connection,
}

fn parse_device_id(text: &str) -> CliResult<[u8; 16]> {
    let bytes = text.as_bytes();
    if bytes.len() != 32 {
        return Err("Geräte-ID muss aus 32 Hex-Zeichen bestehen".into());
    }
    let mut id = [0u8; 16];
    for (index, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk)?;
        id[index] =
            u8::from_str_radix(pair, 16).map_err(|_| "Geräte-ID enthält ungültige Hex-Zeichen")?;
    }
    Ok(id)
}

fn sync_config(parsed: &Parsed) -> CliResult<EndpointConfig> {
    if let Some(relays) = flag(parsed, "relay") {
        let list: Vec<String> = relays
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect();
        if list.is_empty() {
            return Err("--relay benötigt mindestens eine URL".into());
        }
        let config = EndpointConfig::with_relays(list)
            .map_err(|err| format!("Relay-Konfiguration ungültig: {err}"))?;
        Ok(config.with_discovery(DiscoveryMode::Mdns))
    } else {
        Ok(EndpointConfig::lan())
    }
}

fn confirm_yes(prompt: &str) -> CliResult<bool> {
    print!("{prompt} [ja/nein]: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let answer = line.trim().to_lowercase();
    Ok(matches!(answer.as_str(), "ja" | "j" | "yes" | "y"))
}

fn open_sync_context(vault_path: &PathBuf, db_path: &PathBuf) -> CliResult<SyncContext> {
    let file = load_vault(vault_path)?;
    let passphrase = prompt_existing("Passphrase")?;
    let unlocked = file.unlock(passphrase.as_bytes()).map_err(|err| {
        format!(
            "Vault konnte nicht entsperrt werden (Passphrase falsch oder Datei beschädigt): {err}"
        )
    })?;
    let mut conn =
        Connection::open(db_path).map_err(|err| format!("{}: {err}", db_path.display()))?;
    let keys = unlocked.sync_keys();
    let node =
        SyncNode::load_sqlite(&mut conn, keys.root_key(), keys.vault_key()).map_err(|err| {
            format!(
                "Sync-Store konnte nicht geladen werden (falscher Vault oder beschädigt): {err}"
            )
        })?;
    if node.vault_id() != keys.vault_id().to_bytes() {
        return Err("Sync-Store gehört zu einem anderen Vault".into());
    }
    if node.epoch() != keys.epoch() {
        return Err(format!(
            "Epoche von Vault ({}) und Sync-Store ({}) unterscheidet sich; Sync-Store bitte neu initialisieren oder Vault wiederherstellen",
            keys.epoch(),
            node.epoch()
        )
        .into());
    }
    Ok(SyncContext {
        unlocked,
        node,
        conn,
    })
}

async fn ensure_online(node: &IrohSyncNode, has_relays: bool) -> CliResult<()> {
    if has_relays {
        tokio::time::timeout(Duration::from_secs(15), node.wait_online())
            .await
            .map_err(|_| "Relay-Verbindung konnte nicht rechtzeitig hergestellt werden")?;
    }
    Ok(())
}

fn cmd_sync_init(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &["device-name"])?;
    if parsed.positionals.len() != 2 {
        return Err(
            "Verwendung: safeky sync-init <vault.safeky> <sync.db> [--device-name <name>]".into(),
        );
    }
    let vault_path = PathBuf::from(&parsed.positionals[0]);
    let db_path = PathBuf::from(&parsed.positionals[1]);
    if db_path.exists() {
        return Err(format!("{} existiert bereits", db_path.display()).into());
    }
    let file = load_vault(&vault_path)?;
    let passphrase = prompt_existing("Passphrase")?;
    let unlocked = file.unlock(passphrase.as_bytes())?;
    let keys = unlocked.sync_keys();
    let identity = DeviceIdentity::generate()?;
    let device_name = flag(&parsed, "device-name").unwrap_or("Safeky CLI");
    let mut node = SyncNode::new_named(
        identity,
        device_name,
        keys.root_key().clone(),
        keys.vault_key().clone(),
        keys.vault_id().to_bytes(),
        keys.epoch(),
    )?;
    for item in unlocked.items() {
        node.set_item(item)?;
    }
    let mut conn =
        Connection::open(&db_path).map_err(|err| format!("{}: {err}", db_path.display()))?;
    node.save_sqlite(&mut conn)?;
    println!("Sync-Gerät initialisiert.");
    println!("Geräte-ID: {}", hex(&node.device_id()));
    println!("Sync-Store: {}", db_path.display());
    println!("Einträge übernommen: {}", node.item_count());
    Ok(())
}

fn cmd_devices(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &[])?;
    if parsed.positionals.len() != 2 {
        return Err("Verwendung: safeky devices <vault.safeky> <sync.db>".into());
    }
    let vault_path = PathBuf::from(&parsed.positionals[0]);
    let db_path = PathBuf::from(&parsed.positionals[1]);
    let ctx = open_sync_context(&vault_path, &db_path)?;
    println!("Vault: {}", ctx.unlocked.name());
    println!("Vault-ID: {}", hex(ctx.unlocked.vault_id().as_bytes()));
    println!("Epoche: {}", ctx.node.epoch());
    println!(
        "Geräteliste-Revision: {}",
        ctx.node.device_list().revision()
    );
    println!("Lokales Gerät: {}", hex(&ctx.node.device_id()));
    for entry in ctx.node.device_list().entries() {
        let status = match entry.status {
            DeviceStatus::Active => "aktiv",
            DeviceStatus::Revoked => "widerrufen",
        };
        println!(
            "{}  {:<10}  {}{}",
            hex(&entry.identity.device_id()),
            status,
            entry.name,
            if entry.identity.device_id() == ctx.node.device_id() {
                " (dieses Gerät)"
            } else {
                ""
            }
        );
    }
    Ok(())
}

fn cmd_sync_now(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &["peer", "addr", "relay"])?;
    if parsed.positionals.len() != 2 {
        return Err("Verwendung: safeky sync-now <vault.safeky> <sync.db> --peer <endpoint-id> [--addr <ip:port>] [--relay <url>]".into());
    }
    let vault_path = PathBuf::from(&parsed.positionals[0]);
    let db_path = PathBuf::from(&parsed.positionals[1]);
    let peer_id: EndpointId = required_flag(&parsed, "peer")?
        .parse()
        .map_err(|err| format!("Peer-Endpoint-ID ungültig: {err}"))?;
    let mut peer_addr = EndpointAddr::new(peer_id);
    if let Some(addr) = flag(&parsed, "addr") {
        let socket: std::net::SocketAddr = addr
            .parse()
            .map_err(|err| format!("--addr ist keine gültige Socket-Adresse: {err}"))?;
        peer_addr = peer_addr.with_ip_addr(socket);
    }
    let config = sync_config(&parsed)?;
    let has_relays = !config.relay_urls().is_empty();
    let SyncContext {
        mut unlocked,
        mut node,
        mut conn,
    } = open_sync_context(&vault_path, &db_path)?;
    // Push local vault edits into the causal documents before syncing.
    for item in unlocked.items() {
        node.set_item(item)?;
    }
    let runtime = tokio::runtime::Runtime::new()?;
    let result: CliResult<Vec<Item>> = runtime.block_on(async {
        let iroh_node = IrohSyncNode::bind(node, config)
            .await
            .map_err(|err| format!("iroh-Endpunkt konnte nicht gestartet werden: {err}"))?;
        ensure_online(&iroh_node, has_relays).await?;
        iroh_node
            .sync_with(peer_addr)
            .await
            .map_err(|err| format!("Sync fehlgeschlagen: {err}"))?;
        iroh_node
            .with_node(|node| node.save_sqlite(&mut conn))
            .await
            .map_err(|err| format!("Sync-Store speichern fehlgeschlagen: {err}"))?;
        let resolved = iroh_node.with_node(|node| node.resolved_items()).await;
        iroh_node
            .shutdown()
            .await
            .map_err(|err| format!("iroh-Shutdown fehlgeschlagen: {err}"))?;
        match resolved {
            Ok(items) => Ok(items),
            Err(err) => Err(format!(
                "Sync angewendet und gespeichert, aber Konflikte sind offen (bitte in der UI auflösen): {err}"
            )
            .into()),
        }
    });
    let items = result?;
    unlocked.replace_items(items)?;
    save_unlocked(&vault_path, &unlocked)?;
    println!(
        "Synchronisiert: {} aktive Einträge im Vault",
        unlocked.items().count()
    );
    Ok(())
}

fn cmd_sync_invite(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &["relay"])?;
    if parsed.positionals.len() != 3 {
        return Err("Verwendung: safeky sync-invite <vault.safeky> <sync.db> <einladung.txt> [--relay <url>]".into());
    }
    let vault_path = PathBuf::from(&parsed.positionals[0]);
    let db_path = PathBuf::from(&parsed.positionals[1]);
    let invite_path = PathBuf::from(&parsed.positionals[2]);
    let config = sync_config(&parsed)?;
    let has_relays = !config.relay_urls().is_empty();
    let SyncContext { node, mut conn, .. } = open_sync_context(&vault_path, &db_path)?;
    let runtime = tokio::runtime::Runtime::new()?;
    let result: CliResult<()> = runtime.block_on(async {
        let iroh_node = IrohSyncNode::bind(node, config)
            .await
            .map_err(|err| format!("iroh-Endpunkt konnte nicht gestartet werden: {err}"))?;
        ensure_online(&iroh_node, has_relays).await?;
        let invite = iroh_node
            .create_pairing_invite(now_secs().saturating_add(600))
            .await
            .map_err(|err| format!("Einladung konnte nicht erstellt werden: {err}"))?;
        let encoded = invite
            .encode()
            .map_err(|err| format!("Einladung konnte nicht kodiert werden: {err}"))?;
        fs::write(&invite_path, encoded)
            .map_err(|err| format!("{}: {err}", invite_path.display()))?;
        println!("Einladung gespeichert: {}", invite_path.display());
        println!("Gültig für 10 Minuten. Auf dem neuen Gerät `sync-join` ausführen.");
        println!("Endpoint-ID dieses Geräts: {}", iroh_node.endpoint_id());

        let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
        let info = loop {
            match iroh_node.pending_pairing().await {
                Ok(Some(info)) => break info,
                Ok(None) => {}
                Err(err) => {
                    let _ = iroh_node.shutdown().await;
                    return Err(format!("Pairing-Status konnte nicht gelesen werden: {err}").into());
                }
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = iroh_node.shutdown().await;
                return Err("Timeout: kein neues Gerät hat die Einladung verwendet".into());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        println!(
            "Neues Gerät: {} ({})",
            info.joiner_name,
            hex(&info.joiner_device)
        );
        println!("SAS: {}", info.sas);
        if !confirm_yes("SAS auf beiden Geräten identisch? Paarung bestätigen")? {
            iroh_node.cancel_pairing().await;
            let _ = iroh_node.shutdown().await;
            return Err("Paarung abgebrochen".into());
        }
        iroh_node
            .confirm_pairing(&info.sas)
            .await
            .map_err(|err| format!("Bestätigung fehlgeschlagen: {err}"))?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        loop {
            match iroh_node.pending_pairing().await {
                Ok(None) => break,
                Ok(Some(_)) => {}
                Err(err) => {
                    let _ = iroh_node.shutdown().await;
                    return Err(format!("Pairing-Status konnte nicht gelesen werden: {err}").into());
                }
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = iroh_node.shutdown().await;
                return Err("Timeout: neues Gerät hat das Pairing-Bundle nicht abgeholt".into());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        iroh_node
            .with_node(|node| node.save_sqlite(&mut conn))
            .await
            .map_err(|err| format!("Sync-Store speichern fehlgeschlagen: {err}"))?;
        iroh_node
            .shutdown()
            .await
            .map_err(|err| format!("iroh-Shutdown fehlgeschlagen: {err}"))?;
        println!("Paarung abgeschlossen. Geräteliste gespeichert.");
        Ok(())
    });
    result
}

fn cmd_sync_join(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &["name", "device-name", "relay"])?;
    if parsed.positionals.len() != 3 {
        return Err("Verwendung: safeky sync-join <new-vault.safeky> <sync.db> <einladung.txt> [--name <vaultname>] [--device-name <name>] [--relay <url>]".into());
    }
    let vault_path = PathBuf::from(&parsed.positionals[0]);
    let db_path = PathBuf::from(&parsed.positionals[1]);
    let invite_path = PathBuf::from(&parsed.positionals[2]);
    if vault_path.exists() {
        return Err(format!("{} existiert bereits", vault_path.display()).into());
    }
    let invite_text = fs::read_to_string(&invite_path)
        .map_err(|err| format!("{}: {err}", invite_path.display()))?;
    let invite = PairingInvite::decode(&invite_text)
        .map_err(|err| format!("Einladung ist ungültig: {err}"))?;
    let vault_name = flag(&parsed, "name").unwrap_or("Safeky Vault");
    let device_name = flag(&parsed, "device-name").unwrap_or("Neues Gerät");
    let config = sync_config(&parsed)?;
    let passphrase = prompt_new_passphrase()?;
    let identity = DeviceIdentity::generate()?;
    let runtime = tokio::runtime::Runtime::new()?;
    let result: CliResult<(safeky_p2p::PairedVault, Vec<Item>)> = runtime.block_on(async {
        let pending = PendingJoiner::start(&invite, identity, device_name, &config)
            .await
            .map_err(|err| format!("Paarung konnte nicht gestartet werden: {err}"))?;
        println!("SAS: {}", pending.sas());
        if !confirm_yes("SAS auf dem Bestandsgerät bestätigen lassen und hier bestätigen")? {
            return Err("Paarung abgebrochen".into());
        }
        let joined = pending
            .finish_waiting(Duration::from_secs(120))
            .await
            .map_err(|err| format!("Paarung konnte nicht abgeschlossen werden: {err}"))?;
        let mut conn =
            Connection::open(&db_path).map_err(|err| format!("{}: {err}", db_path.display()))?;
        let items = joined
            .node
            .with_node(|node| node.resolved_items())
            .await
            .map_err(|err| format!("Snapshot konnte nicht gelesen werden: {err}"))?;
        joined
            .node
            .with_node(|node| node.save_sqlite(&mut conn))
            .await
            .map_err(|err| format!("Sync-Store speichern fehlgeschlagen: {err}"))?;
        let material = joined.material;
        joined
            .node
            .shutdown()
            .await
            .map_err(|err| format!("iroh-Shutdown fehlgeschlagen: {err}"))?;
        Ok((material, items))
    });
    let (material, items) = result?;
    let (file, recovery) = VaultFile::from_paired(
        passphrase.as_bytes(),
        vault_name,
        VaultId::from_bytes(material.vault_id),
        material.epoch,
        material.root_key.clone(),
        material.vault_key.clone(),
        items,
        Argon2Params::calibrated(),
    )?;
    save_vault(&vault_path, &file)?;
    println!("Vault erstellt: {}", vault_path.display());
    println!("Vault-ID: {}", hex(file.vault_id().as_bytes()));
    println!(
        "Geräteliste: {} aktive Geräte, Epoche {}",
        material.device_list.active_entries().count(),
        material.epoch
    );
    println!("Recovery-Code (einmalig sicher aufbewahren):");
    println!("  {}", recovery.encode());
    Ok(())
}

fn cmd_revoke(args: Vec<String>) -> CliResult<()> {
    let parsed = parse_args(args, &[])?;
    if parsed.positionals.len() != 3 {
        return Err("Verwendung: safeky revoke <vault.safeky> <sync.db> <device-id>".into());
    }
    let vault_path = PathBuf::from(&parsed.positionals[0]);
    let db_path = PathBuf::from(&parsed.positionals[1]);
    let target = parse_device_id(&parsed.positionals[2])?;
    let file = load_vault(&vault_path)?;
    let passphrase = prompt_existing("Passphrase")?;
    let mut unlocked = file.unlock(passphrase.as_bytes())?;
    let mut conn =
        Connection::open(&db_path).map_err(|err| format!("{}: {err}", db_path.display()))?;
    let keys = unlocked.sync_keys();
    let mut node = SyncNode::load_sqlite(&mut conn, keys.root_key(), keys.vault_key())
        .map_err(|err| format!("Sync-Store konnte nicht geladen werden: {err}"))?;
    let new_root = SymmetricKey::generate()?;
    let new_vault = SymmetricKey::generate()?;
    let new_epoch = node.epoch().checked_add(1).ok_or("Epoche übergelaufen")?;
    node.revoke_device(target, new_root.clone(), new_vault.clone())?;
    let recovery_input =
        rpassword::prompt_password("Recovery-Code (zum Neu-Wrappen des Root-Keys): ")?;
    let recovery = RecoveryCode::parse(&recovery_input)
        .map_err(|_| "Recovery-Code ist ungültig (Format oder Prüfsumme)")?;
    unlocked.rotate_keys(
        new_epoch,
        new_root,
        new_vault,
        passphrase.as_bytes(),
        &recovery,
        Argon2Params::calibrated(),
    )?;
    node.save_sqlite(&mut conn)?;
    save_unlocked(&vault_path, &unlocked)?;
    println!("Gerät widerrufen und Schlüssel rotiert.");
    println!("Neue Epoche: {new_epoch}");
    println!("Geräteliste-Revision: {}", node.device_list().revision());
    println!("Andere aktive Geräte erhalten die neuen Schlüssel beim nächsten Sync.");
    Ok(())
}
