// SPDX-License-Identifier: GPL-3.0-or-later
//! Minimal command-line client for the Safeky M1 local vault.
//!
//! Status: M1 development tool. It is intentionally small and only covers
//! local single-file vaults. Interactive passphrase prompts use hidden input
//! via `rpassword`; never pass secrets on the command line.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use safeky_crypto::kdf::Argon2Params;
use safeky_model::{AttachmentRef, Item, ItemId, ItemKind, LoginData, Passkey, Totp};
use safeky_vault::{RecoveryCode, UnlockedVault, VaultFile};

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
    let (file, recovery) = VaultFile::create(passphrase.as_bytes(), name, Argon2Params::default())?;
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
    let input = fs::read(&import_path).map_err(|e| format!("{}: {e}", import_path.display()))?;
    let now = now_secs();
    let result = match format {
        "bitwarden-json" => safeky_import::import_bitwarden_json(&input, now)?,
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
    save_unlocked(&vault_path, &unlocked)?;
    println!(
        "Import abgeschlossen: {imported_items} Einträge, {folder_count} Ordner, {} Warnungen",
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
    unlocked.change_passphrase(new_passphrase.as_bytes(), Argon2Params::default())?;
    save_unlocked(&path, &unlocked)?;
    println!("Passphrase wurde neu gesetzt. Der Recovery-Code bleibt gültig.");
    Ok(())
}
