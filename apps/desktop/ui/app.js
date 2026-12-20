/* SPDX-License-Identifier: GPL-3.0-or-later */
"use strict";

const tauri = window.__TAURI__;
const invoke = (command, args) => {
  if (!tauri || !tauri.core) {
    return Promise.reject(new Error("Tauri-IPC ist nicht verfügbar."));
  }
  return tauri.core.invoke(command, args || {});
};

const state = {
  status: null,
  tab: "items",
  items: [],
  folders: [],
  folderFilter: "",
  selectedId: null,
  selected: null,
  revealPassword: false,
  conflicts: [],
  pairing: { invite: null, join: null },
  joinSas: null,
  joinInviter: "",
  authMode: "create",
  busy: false,
  inviteBusy: false,
  search: "",
};

const $ = (id) => document.getElementById(id);

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "class") el.className = value;
      else if (key === "text") el.textContent = value;
      else if (key === "html") el.innerHTML = value;
      else if (key === "dataset") Object.assign(el.dataset, value);
      else if (key.startsWith("on") && typeof value === "function") {
        el.addEventListener(key.slice(2).toLowerCase(), value);
      } else if (key in el && key !== "list" && key !== "form") {
        try {
          el[key] = value;
        } catch {
          el.setAttribute(key, value);
        }
      } else {
        el.setAttribute(key, value);
      }
    }
  }
  appendChildren(el, children);
  return el;
}

function appendChildren(el, children) {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (Array.isArray(child)) appendChildren(el, child);
    else if (child instanceof Node) el.appendChild(child);
    else el.appendChild(document.createTextNode(String(child)));
  }
}

function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

let toastTimer = null;
function toast(message, isError = false) {
  const el = $("toast");
  el.textContent = message;
  el.className = isError ? "toast error" : "toast";
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.hidden = true;
  }, isError ? 6000 : 3500);
}

function errorMessage(err) {
  if (typeof err === "string") return err;
  if (err && typeof err.message === "string") return err.message;
  return String(err);
}

let clipboardClearTimer = null;
async function copyText(text, sensitive = false) {
  let copied = false;
  try {
    await navigator.clipboard.writeText(text);
    copied = true;
  } catch {
    // Fallback for WebViews without clipboard API permission.
  }
  if (!copied) {
    const textarea = h("textarea", { value: text });
    document.body.appendChild(textarea);
    textarea.select();
    try {
      document.execCommand("copy");
      copied = true;
    } catch {
      toast("Kopieren nicht möglich; Text bitte manuell markieren.", true);
    }
    document.body.removeChild(textarea);
  }
  if (!copied) return;
  toast(
    sensitive
      ? "In die Zwischenablage kopiert (wird nach 30 s automatisch geleert)."
      : "In die Zwischenablage kopiert.",
  );
  if (sensitive) {
    clearTimeout(clipboardClearTimer);
    clipboardClearTimer = setTimeout(async () => {
      try {
        if (document.hasFocus()) {
          await navigator.clipboard.writeText("");
        }
      } catch {
        // Clipboard clearing is best effort.
      }
    }, 30000);
  }
}

function applyTheme(theme) {
  document.body.dataset.theme = theme;
  localStorage.setItem("safeky-theme", theme);
}

function formatTime(secs) {
  if (!secs) return "-";
  try {
    return new Date(secs * 1000).toLocaleString("de-DE");
  } catch {
    return String(secs);
  }
}

function shortId(id, length = 10) {
  if (!id) return "-";
  return id.length > length ? `${id.slice(0, length)}…` : id;
}

// ---------------------------------------------------------------------------
// Status / data refresh
// ---------------------------------------------------------------------------

async function refreshData() {
  if (!state.status || !state.status.unlocked) {
    state.items = [];
    state.folders = [];
    state.conflicts = [];
    state.selected = null;
    return;
  }
  const [items, conflicts, folders] = await Promise.all([
    invoke("list_items"),
    invoke("list_conflicts"),
    invoke("list_folders"),
  ]);
  state.items = items;
  state.conflicts = conflicts;
  state.folders = folders;
  if (state.selectedId) {
    const stillThere = items.some((item) => item.id === state.selectedId);
    if (!stillThere) {
      state.selectedId = null;
      state.selected = null;
    }
  }
}

async function refreshStatus(options = {}) {
  try {
    state.status = await invoke("get_status");
    await refreshData();
    if (state.status.unlocked) {
      try {
        state.pairing = await invoke("get_pairing_state");
      } catch {
        // Polling/refresh should never block the UI.
      }
    } else {
      state.pairing = { invite: null, join: null };
    }
    if (options.render !== false) renderAll();
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

async function refreshPairingAndRender() {
  if (!state.status || !state.status.unlocked) return;
  if (state.inviteBusy) return;
  try {
    const before = state.pairing?.invite;
    const pairing = await invoke("get_pairing_state");
    state.pairing = pairing;
    const after = pairing.invite;
    if (JSON.stringify(before) !== JSON.stringify(after)) {
      if (state.tab === "sync") renderInvitePanelOnly();
      if (before && !after) {
        // Invitation finished or was cancelled elsewhere; refresh full state.
        refreshStatus();
      }
    }
  } catch {
    // ignore transient polling errors
  }
}

// ---------------------------------------------------------------------------
// Render: frame, header, nav
// ---------------------------------------------------------------------------

function renderAll() {
  const status = state.status;
  applyTheme(localStorage.getItem("safeky-theme") || "system");
  renderHeader();
  renderNav();
  renderScreen();
}

function renderHeader() {
  const status = state.status;
  const label = $("vault-label");
  const actions = $("topbar-actions");
  clear(label);
  clear(actions);
  if (!status) return;
  if (status.unlocked) {
    label.textContent = status.vault_name ? `– ${status.vault_name}` : "";
    if (status.last_sync) {
      const cls = status.last_sync.ok ? "badge ok" : "badge danger";
      actions.appendChild(
        h("span", {
          class: cls,
          text: status.last_sync.ok
            ? `Sync ok · ${formatTime(status.last_sync.at)}`
            : "Letzter Sync fehlgeschlagen",
          title: status.last_sync.message,
        }),
      );
    }
    actions.appendChild(
      h(
        "button",
        {
          class: "primary",
          disabled: status.syncing || status.invite_active || status.join_active || state.busy,
          onClick: doSyncNow,
          title: "Alle konfigurierten Peers synchronisieren",
        },
        status.syncing ? "Synchronisiere…" : "Jetzt synchronisieren",
      ),
    );
    actions.appendChild(
      h("button", { onClick: doLock, disabled: state.busy }, "Sperren"),
    );
  } else {
    label.textContent = status.vault_exists ? "– gesperrt" : "– Einrichtung";
    actions.appendChild(
      h("span", { class: "badge", text: `Version ${status.version}` }),
    );
  }
}

function renderNav() {
  const nav = $("nav");
  clear(nav);
  const status = state.status;
  if (!status || !status.unlocked) {
    nav.hidden = true;
    return;
  }
  nav.hidden = false;
  const tabs = [
    ["items", "Einträge"],
    ["sync", "Sync & Geräte"],
    ["transfers", "Backup & Import"],
    ["conflicts", `Konflikte${status.conflicts_count ? ` (${status.conflicts_count})` : ""}`],
    ["settings", "Einstellungen"],
  ];
  for (const [id, label] of tabs) {
    nav.appendChild(
      h("button", {
        class: state.tab === id ? "active" : "",
        text: label,
        onClick: async () => {
          state.tab = id;
          state.revealPassword = false;
          if (id === "sync") {
            try {
              state.pairing = await invoke("get_pairing_state");
            } catch (err) {
              toast(errorMessage(err), true);
            }
          }
          if (id === "items" && state.status) {
            await refreshData();
          }
          renderAll();
        },
      }),
    );
  }
}

function renderScreen() {
  const screen = $("screen");
  clear(screen);
  const status = state.status;
  if (!status) {
    screen.appendChild(h("p", { class: "muted", text: "Lade…" }));
    return;
  }
  if (!status.vault_exists) {
    screen.className = "screen narrow";
    renderOnboarding(screen);
    return;
  }
  if (!status.unlocked) {
    screen.className = "screen narrow";
    renderUnlock(screen);
    return;
  }
  screen.className = "screen";
  if (state.tab === "items") renderItemsTab(screen);
  else if (state.tab === "sync") renderSyncTab(screen);
  else if (state.tab === "transfers") renderTransfersTab(screen);
  else if (state.tab === "conflicts") renderConflictsTab(screen);
  else if (state.tab === "settings") renderSettingsTab(screen);
}

// ---------------------------------------------------------------------------
// Onboarding, join, unlock
// ---------------------------------------------------------------------------

function renderOnboarding(screen) {
  if (state.joinSas) {
    renderJoinSas(screen);
    return;
  }
  screen.appendChild(
    h(
      "div",
      { class: "card auth-card" },
      h("h1", { text: "Willkommen bei Safeky" }),
      h("p", {
        class: "muted",
        text: "Lege einen neuen persönlichen Vault an oder paare dieses Gerät mit einer Einladung eines bestehenden Geräts. Es gibt kein Konto und keinen zentralen Server.",
      }),
      h(
        "div",
        { class: "auth-tabs" },
        h("button", {
          class: state.authMode === "create" ? "active" : "",
          text: "Neuer Vault",
          onClick: () => {
            state.authMode = "create";
            renderAll();
          },
        }),
        h("button", {
          class: state.authMode === "join" ? "active" : "",
          text: "Mit Einladung paaren",
          onClick: () => {
            state.authMode = "join";
            renderAll();
          },
        }),
      ),
      state.authMode === "create" ? buildCreateForm() : buildJoinForm(),
    ),
  );
  screen.appendChild(
    h(
      "div",
      { class: "row compact center-row" },
      h("button", {
        class: "link",
        text: "Vorhandenes .safeky-Backup wiederherstellen",
        onClick: () => openRestoreBackupModal(),
      }),
    ),
  );
}

function buildCreateForm() {
  const status = state.status;
  const error = h("div", { class: "error-text" });
  const pass = h("input", { type: "password", placeholder: "Mindestens 8 Zeichen", autocomplete: "new-password" });
  const pass2 = h("input", { type: "password", autocomplete: "new-password" });
  const vaultName = h("input", { type: "text", value: "Mein Safeky Vault" });
  const deviceName = h("input", { type: "text", value: status.device_name || "Desktop" });
  const submit = h("button", { class: "primary", type: "submit", text: "Vault erstellen" });
  const form = h(
    "form",
    {
      onSubmit: async (event) => {
        event.preventDefault();
        error.textContent = "";
        if (pass.value.length < 8) {
          error.textContent = "Die Passphrase muss mindestens 8 Zeichen lang sein.";
          return;
        }
        if (pass.value !== pass2.value) {
          error.textContent = "Die Passphrasen stimmen nicht überein.";
          return;
        }
        submit.disabled = true;
        submit.textContent = "Erstelle Vault (Argon2id)…";
        try {
          const result = await invoke("create_vault", {
            passphrase: pass.value,
            vaultName: vaultName.value,
            deviceName: deviceName.value,
          });
          state.status = result.status;
          state.tab = "items";
          await refreshData();
          renderAll();
          openRecoveryModal(result.recovery_code);
        } catch (err) {
          error.textContent = errorMessage(err);
        } finally {
          submit.disabled = false;
          submit.textContent = "Vault erstellen";
        }
      },
    },
    h("div", { class: "field" }, h("label", { text: "Vault-Name" }), vaultName),
    h("div", { class: "field" }, h("label", { text: "Gerätename" }), deviceName),
    h("div", { class: "field" }, h("label", { text: "Master-Passphrase" }), pass),
    h("div", { class: "field" }, h("label", { text: "Passphrase wiederholen" }), pass2),
    h("p", {
      class: "hint",
      text: "Die Passphrase schützt den Vault nur auf diesem Gerät. Vergisst du sie, hilft nur der Recovery-Code oder ein Backup.",
    }),
    error,
    h("div", { class: "modal-actions" }, submit),
  );
  return form;
}

function buildJoinForm() {
  const status = state.status;
  const error = h("div", { class: "error-text" });
  const invite = h("textarea", {
    class: "invite-text",
    placeholder: "safeky-invite-v1\n…",
  });
  const vaultName = h("input", { type: "text", value: "Mein Safeky Vault" });
  const deviceName = h("input", { type: "text", value: status.device_name || "Desktop" });
  const pass = h("input", { type: "password", placeholder: "Mindestens 8 Zeichen", autocomplete: "new-password" });
  const pass2 = h("input", { type: "password", autocomplete: "new-password" });
  const submit = h("button", { class: "primary", type: "submit", text: "Pairing starten" });
  return h(
    "form",
    {
      onSubmit: async (event) => {
        event.preventDefault();
        error.textContent = "";
        if (pass.value.length < 8) {
          error.textContent = "Die Passphrase muss mindestens 8 Zeichen lang sein.";
          return;
        }
        if (pass.value !== pass2.value) {
          error.textContent = "Die Passphrasen stimmen nicht überein.";
          return;
        }
        submit.disabled = true;
        submit.textContent = "Verbinde mit dem Bestandsgerät…";
        try {
          const result = await invoke("join_start", {
            inviteText: invite.value,
            vaultName: vaultName.value,
            deviceName: deviceName.value,
            passphrase: pass.value,
          });
          state.joinSas = result.sas;
          state.joinInviter = result.inviterName;
          renderAll();
        } catch (err) {
          error.textContent = errorMessage(err);
        } finally {
          submit.disabled = false;
          submit.textContent = "Pairing starten";
        }
      },
    },
    h(
      "div",
      { class: "field" },
      h("label", { text: "Einladung (Text/QR-Inhalt vom Bestandsgerät)" }),
      invite,
    ),
    h("div", { class: "row" },
      h("div", { class: "field" }, h("label", { text: "Vault-Name" }), vaultName),
      h("div", { class: "field" }, h("label", { text: "Gerätename" }), deviceName),
    ),
    h("div", { class: "field" }, h("label", { text: "Neue lokale Master-Passphrase für dieses Gerät" }), pass),
    h("div", { class: "field" }, h("label", { text: "Passphrase wiederholen" }), pass2),
    h("p", {
      class: "hint",
      text: "Das Bestandsgerät muss entsperrt sein und die Einladung muss innerhalb von 10 Minuten verwendet werden. Der SAS-Code muss auf beiden Geräten identisch sein.",
    }),
    error,
    h("div", { class: "modal-actions" }, submit),
  );
}

function renderJoinSas(screen) {
  const error = h("div", { class: "error-text" });
  const sasInput = h("input", {
    type: "text",
    inputMode: "numeric",
    maxlength: 8,
    placeholder: "8 Ziffern vom Bestandsgerät",
    autocomplete: "off",
  });
  const confirm = h("button", {
    class: "primary",
    text: "SAS eingeben und Paarung abschließen",
    onClick: async () => {
      error.textContent = "";
      confirm.disabled = true;
      confirm.textContent = "Warte auf Bestätigung des Bestandsgeräts…";
      try {
        const result = await invoke("join_confirm", { sas: sasInput.value.trim() });
        state.joinSas = null;
        state.joinInviter = "";
        state.status = result.status;
        state.tab = "items";
        await refreshData();
        renderAll();
        openRecoveryModal(result.recovery_code);
      } catch (err) {
        error.textContent = errorMessage(err);
        confirm.disabled = false;
        confirm.textContent = "SAS eingeben und Paarung abschließen";
      }
    },
  });
  const cancel = h("button", {
    text: "Abbrechen",
    onClick: async () => {
      try {
        await invoke("join_cancel");
      } catch (err) {
        toast(errorMessage(err), true);
      }
      state.joinSas = null;
      state.joinInviter = "";
      renderAll();
    },
  });
  screen.appendChild(
    h(
      "div",
      { class: "card auth-card" },
      h("h1", { text: "SAS vergleichen" }),
      h("p", {
        class: "muted",
        text: `Einladung von „${state.joinInviter || "Bestandsgerät"}“ empfangen. Vergleiche die 8 Ziffern mit der Anzeige auf dem Bestandsgerät und tippe sie zur Bestätigung ein.`,
      }),
      h("div", { class: "sas", text: state.joinSas }),
      h("div", { class: "field" }, h("label", { text: "SAS vom Bestandsgerät" }), sasInput),
      h("p", {
        class: "hint",
        text: "Erst wenn der Code auf beiden Geräten übereinstimmt und dort bestätigt wurde, wird der Vault übertragen. Stimmt er nicht, brich die Paarung ab.",
      }),
      error,
      h("div", { class: "modal-actions" }, cancel, confirm),
    ),
  );
}

function renderUnlock(screen) {
  const error = h("div", { class: "error-text" });
  const pass = h("input", {
    type: "password",
    placeholder: "Master-Passphrase",
    autocomplete: "current-password",
    autofocus: true,
  });
  const submit = h("button", { class: "primary", type: "submit", text: "Entsperren" });
  screen.appendChild(
    h(
      "div",
      { class: "card auth-card" },
      h("h1", { text: "Vault entsperren" }),
      h("p", {
        class: "muted",
        text: "Alle Daten bleiben verschlüsselt auf diesem Gerät. Nach dem Schließen des Fensters läuft Safeky im Tray weiter, bis du sperrst oder beendest.",
      }),
      h(
        "form",
        {
          onSubmit: async (event) => {
            event.preventDefault();
            error.textContent = "";
            submit.disabled = true;
            submit.textContent = "Entsperre…";
            try {
              state.status = await invoke("unlock_vault", { passphrase: pass.value });
              state.pairing = await invoke("get_pairing_state");
              state.tab = "items";
              state.selectedId = null;
              state.selected = null;
              await refreshData();
              renderAll();
            } catch (err) {
              error.textContent = errorMessage(err);
            } finally {
              submit.disabled = false;
              submit.textContent = "Entsperren";
            }
          },
        },
        h("div", { class: "field" }, h("label", { text: "Master-Passphrase" }), pass),
        error,
        h("div", { class: "modal-actions" }, submit),
      ),
      h("p", { class: "hint mono", text: `Vault-Datei: ${state.status.vault_path}` }),
    ),
  );
  screen.appendChild(
    h(
      "div",
      { class: "row compact center-row" },
      h("button", {
        class: "link",
        text: "Vault aus Backup wiederherstellen",
        onClick: () => openRestoreBackupModal(),
      }),
    ),
  );
}

// ---------------------------------------------------------------------------
// Header actions
// ---------------------------------------------------------------------------

async function doSyncNow() {
  if (state.busy) return;
  state.busy = true;
  renderHeader();
  try {
    const status = await invoke("sync_now");
    state.status = status;
    state.pairing = await invoke("get_pairing_state");
    await refreshData();
    if (status.last_sync) {
      toast(status.last_sync.message, !status.last_sync.ok);
    } else {
      toast("Synchronisation abgeschlossen.");
    }
  } catch (err) {
    const message = errorMessage(err);
    try {
      state.status = await invoke("get_status");
      await refreshData();
    } catch {
      // ignore
    }
    if (message.includes("NEUE_EPOCHE:")) {
      openEpochRotationModal(message);
    } else {
      toast(message, true);
    }
  } finally {
    state.busy = false;
    renderAll();
  }
}

function openEpochRotationModal(message) {
  if (document.querySelector(".modal-backdrop")) return;
  const error = h("div", { class: "error-text" });
  const recovery = h("input", { type: "text", placeholder: "XXXX-XXXX-…", autocomplete: "off" });
  const submit = h("button", { type: "primary", type: "submit", text: "Lokale Schlüssel umstellen" });
  const form = h(
    "form",
    {
      onSubmit: async (event) => {
        event.preventDefault();
        error.textContent = "";
        submit.disabled = true;
        try {
          await invoke("complete_epoch_rotation", { recoveryCode: recovery.value });
          closeModal();
          toast("Lokale Schlüssel auf die neue Epoche umgestellt.");
          await refreshStatus();
          if (state.status && state.status.unlocked) {
            try {
              state.status = await invoke("sync_now");
              await refreshData();
              renderAll();
              toast("Synchronisation abgeschlossen.");
            } catch (syncErr) {
              toast(errorMessage(syncErr), true);
            }
          }
        } catch (err) {
          error.textContent = errorMessage(err);
        } finally {
          submit.disabled = false;
          submit.textContent = "Lokale Schlüssel umstellen";
        }
      },
    },
    h("p", {
      text: "Ein anderes Gerät hat ein widerrufenes Gerät entfernt und die Vault-Schlüssel rotiert. Damit dieses Gerät weiter synchronisieren kann, müssen die neuen Schlüssel auch lokal unter deiner Passphrase und deinem Recovery-Code gesichert werden.",
    }),
    h("div", { class: "warning-box", text: message.replace("NEUE_EPOCHE:", "").trim() }),
    h("div", { class: "field" },
      h("label", { text: "Recovery-Code dieses Vaults" }),
      recovery,
    ),
    error,
    h("div", { class: "modal-actions" },
      h("button", { type: "button", text: "Abbrechen", onClick: closeModal }),
      submit,
    ),
  );
  openModal("Neue Vault-Epoche übernehmen", form);
}

async function doLock() {
  state.busy = true;
  try {
    state.status = await invoke("lock_vault");
    state.selectedId = null;
    state.selected = null;
    state.revealPassword = false;
    state.tab = "items";
    state.pairing = { invite: null, join: null };
    renderAll();
  } catch (err) {
    toast(errorMessage(err), true);
  } finally {
    state.busy = false;
    renderHeader();
  }
}

// ---------------------------------------------------------------------------
// Items
// ---------------------------------------------------------------------------

function folderNameById(id) {
  if (!id) return "";
  const folder = state.folders.find((entry) => entry.id === id);
  return folder ? folder.name : "";
}

function folderPath(id) {
  if (!id) return "";
  const parts = [];
  const seen = new Set();
  let current = state.folders.find((entry) => entry.id === id);
  while (current && !seen.has(current.id)) {
    seen.add(current.id);
    parts.unshift(current.name);
    current = current.parent_id ? state.folders.find((entry) => entry.id === current.parent_id) : null;
  }
  return parts.join(" / ");
}

function folderOptions(emptyLabel, selectedId) {
  const select = h(
    "select",
    null,
    h("option", { value: "", text: emptyLabel }),
    state.folders
      .map((folder) => ({ folder, path: folderPath(folder.id) || folder.name }))
      .sort((a, b) => a.path.localeCompare(b.path, "de"))
      .map(({ folder, path }) => h("option", { value: folder.id, text: path })),
  );
  select.value = selectedId || "";
  return select;
}

function renderItemsTab(screen) {
  const folderSelect = folderOptions("Alle Ordner", state.folderFilter);
  folderSelect.addEventListener("change", (event) => {
    state.folderFilter = event.target.value;
    renderItemListOnly();
  });
  const toolbar = h(
    "div",
    { class: "toolbar" },
    h("input", {
      type: "search",
      placeholder: "Einträge durchsuchen…",
      value: state.search,
      onInput: (event) => {
        state.search = event.target.value;
        renderItemListOnly();
      },
    }),
    folderSelect,
    h("button", {
      text: "Ordner",
      onClick: openFolderManager,
      title: "Ordner anlegen, umbenennen, verschieben und löschen",
    }),
    h("span", { class: "muted small", text: `${state.items.length} Einträge` }),
    h("span", { class: "spacer" }),
    h("button", {
      class: "primary",
      text: "+ Login",
      onClick: () => openItemModal("login", null),
    }),
    h("button", { text: "+ Notiz", onClick: () => openItemModal("note", null) }),
    h("button", { text: "+ Karte", onClick: () => openItemModal("card", null) }),
    h("button", { text: "+ Identität", onClick: () => openItemModal("identity", null) }),
  );
  const layout = h(
    "div",
    { class: "items-layout" },
    h("div", { class: "card flat", id: "item-list-card" }, h("div", { class: "item-list", id: "item-list" })),
    h("div", { class: "card flat", id: "item-detail-card" }),
  );
  screen.appendChild(toolbar);
  screen.appendChild(layout);
  renderItemListOnly();
  renderItemDetailOnly();
}

function renderItemListOnly() {
  const list = $("item-list");
  if (!list) return;
  clear(list);
  const query = state.search.trim().toLowerCase();
  const filtered = state.items.filter((item) => {
    if (state.folderFilter && item.folder_id !== state.folderFilter) return false;
    if (!query) return true;
    return (
      item.title.toLowerCase().includes(query) ||
      item.username.toLowerCase().includes(query) ||
      item.url.toLowerCase().includes(query) ||
      item.kind.toLowerCase().includes(query) ||
      folderNameById(item.folder_id).toLowerCase().includes(query)
    );
  });
  if (filtered.length === 0) {
    list.appendChild(
      h("p", {
        class: "muted",
        text: state.items.length === 0 ? "Noch keine Einträge. Lege einen Login oder eine Notiz an." : "Keine Treffer.",
      }),
    );
    return;
  }
  for (const item of filtered) {
    const metaParts = [];
    if (item.username) metaParts.push(item.username);
    if (item.url) metaParts.push(item.url);
    const folderName = folderPath(item.folder_id);
    if (folderName) metaParts.push(folderName);
    metaParts.push(item.kind === "login" ? "Login" : item.kind === "note" ? "Notiz" : item.kind);
    list.appendChild(
      h(
        "button",
        {
          class: `item-row${state.selectedId === item.id ? " selected" : ""}`,
          onClick: () => selectItem(item.id),
        },
        h("span", { class: "title", text: item.title }),
        h("span", { class: "meta", text: metaParts.join(" · ") }),
      ),
    );
  }
}

async function selectItem(id) {
  state.selectedId = id;
  state.revealPassword = false;
  try {
    state.selected = await invoke("get_item", { id });
  } catch (err) {
    toast(errorMessage(err), true);
    state.selected = null;
  }
  renderItemListOnly();
  renderItemDetailOnly();
}

function renderItemDetailOnly() {
  const card = $("item-detail-card");
  if (!card) return;
  clear(card);
  const item = state.selected;
  if (!item) {
    card.appendChild(
      h("p", {
        class: "muted",
        text: "Wähle links einen Eintrag aus oder lege einen neuen an.",
      }),
    );
    return;
  }
  const kindLabel =
    item.kind === "login" ? "Login" : item.kind === "note" ? "Sichere Notiz" : item.kind;
  const rows = [];
  rows.push(h("dt", { text: "Titel" }), h("dd", { text: item.title }));
  rows.push(h("dt", { text: "Typ" }), h("dd", { text: kindLabel }));
  rows.push(
    h("dt", { text: "Ordner" }),
    h("dd", { text: folderPath(item.folder_id) || "-" }),
  );
  if (item.kind === "login") {
    rows.push(h("dt", { text: "Benutzername" }), h("dd", { text: item.username || "-" }));
    const passwordText = state.revealPassword ? item.password : "•".repeat(Math.min(item.password.length, 24));
    rows.push(
      h("dt", { text: "Passwort" }),
      h(
        "dd",
        null,
        h("span", { class: "secret", text: passwordText || "-" }),
        " ",
        h("button", {
          class: "link",
          text: state.revealPassword ? "Verbergen" : "Anzeigen",
          onClick: () => {
            state.revealPassword = !state.revealPassword;
            renderItemDetailOnly();
          },
        }),
        " ",
        h("button", {
          class: "link",
          text: "Kopieren",
          onClick: () => copyText(item.password, true),
        }),
      ),
    );
    rows.push(h("dt", { text: "URL" }), h("dd", { text: item.url || "-" }));
    if (item.totp_uri) {
      rows.push(
        h("dt", { text: "TOTP" }),
        h("dd", null, h("div", { id: "totp-box", class: "totp-box" })),
      );
    }
  }
  if (item.kind === "card" && item.card) {
    rows.push(h("dt", { text: "Karteninhaber" }), h("dd", { text: item.card.cardholder_name || "-" }));
    rows.push(h("dt", { text: "Kartennummer" }), h("dd", { class: "secret", text: item.card.number || "-" }));
    rows.push(
      h("dt", { text: "Ablauf" }),
      h("dd", { text: `${String(item.card.expiry_month).padStart(2, "0")}/${item.card.expiry_year}` }),
    );
    rows.push(h("dt", { text: "CVV" }), h("dd", { class: "secret", text: item.card.cvv || "-" }));
    if (item.card.brand) rows.push(h("dt", { text: "Marke" }), h("dd", { text: item.card.brand }));
  }
  if (item.kind === "identity" && item.identity) {
    const id = item.identity;
    rows.push(
      h("dt", { text: "Name" }),
      h("dd", { text: `${id.first_name} ${id.last_name}`.trim() || "-" }),
    );
    rows.push(h("dt", { text: "E-Mail" }), h("dd", { text: id.email || "-" }));
    rows.push(h("dt", { text: "Telefon" }), h("dd", { text: id.phone || "-" }));
    rows.push(
      h("dt", { text: "Adresse" }),
      h("dd", {
        text: [id.address_line1, id.address_line2, `${id.postal_code} ${id.city}`.trim(), id.country]
          .filter(Boolean)
          .join(", "),
      }),
    );
  }
  if (item.tags && item.tags.length) {
    rows.push(h("dt", { text: "Tags" }), h("dd", { text: item.tags.join(", ") }));
  }
  rows.push(h("dt", { text: "Notizen" }), h("dd", { text: item.notes || "-" }));
  if (item.custom_fields && item.custom_fields.length) {
    rows.push(
      h("dt", { text: "Benutzerdefiniert" }),
      h(
        "dd",
        null,
        h(
          "ul",
          { class: "history-list" },
          item.custom_fields.map((field) =>
            h("li", null, `${field.name}: ${field.value}${field.hidden ? " (verborgen)" : ""}`),
          ),
        ),
      ),
    );
  }
  if (item.passkeys && item.passkeys.length) {
    rows.push(
      h("dt", { text: "Passkeys" }),
      h(
        "dd",
        null,
        h(
          "ul",
          { class: "history-list" },
          item.passkeys.map((passkey) =>
            h(
              "li",
              null,
              `${passkey.rp_id}${passkey.username ? ` · ${passkey.username}` : ""} · Algorithmus ${passkey.algorithm} · Sign-Counter ${passkey.sign_count}${passkey.transports.length ? ` · ${passkey.transports.join(", ")}` : ""} `,
              h("button", {
                class: "link danger",
                text: "Entfernen",
                onClick: async () => {
                  if (!window.confirm(`Passkey für „${passkey.rp_id}“ entfernen?`)) return;
                  try {
                    state.selected = await invoke("remove_passkey", {
                      itemId: item.id,
                      index: passkey.index,
                    });
                    await refreshData();
                    renderItemDetailOnly();
                    renderItemListOnly();
                    toast("Passkey entfernt.");
                  } catch (err) {
                    toast(errorMessage(err), true);
                  }
                },
              }),
            ),
          ),
        ),
        item.kind === "login"
          ? h("button", {
              text: "Passkey hinzufügen…",
              onClick: () => openPasskeyModal(item),
            })
          : null,
        h("p", {
          class: "hint",
          text: "Der Passkey-Private-Key bleibt verschlüsselt im Vault; auf Windows 11 und macOS 14+ kann die native Passkey-Provider-Anmeldung über das System verwendet werden.",
        }),
      ),
    );
  } else if (item.kind === "login") {
    rows.push(
      h("dt", { text: "Passkeys" }),
      h(
        "dd",
        null,
        h("button", {
          text: "Passkey hinzufügen…",
          onClick: () => openPasskeyModal(item),
        }),
      ),
    );
  }
  rows.push(
    h("dt", { text: "Anhänge" }),
    h(
      "dd",
      null,
      item.attachments && item.attachments.length
        ? h(
            "ul",
            { class: "history-list" },
            item.attachments.map((attachment) =>
              h(
                "li",
                null,
                `${attachment.name} (${attachment.size_bytes} Bytes${attachment.media_type ? `, ${attachment.media_type}` : ""}) `,
                h("button", {
                  class: "link",
                  text: "Herunterladen",
                  onClick: () => downloadAttachment(item, attachment),
                }),
                " ",
                h("button", {
                  class: "link danger",
                  text: "Entfernen",
                  onClick: () => removeAttachment(item, attachment),
                }),
              ),
            ),
          )
        : h("span", { class: "muted small", text: "Keine Anhänge. " }),
      " ",
      h("button", {
        text: "Anhang hinzufügen…",
        onClick: () => addAttachment(item),
      }),
    ),
  );
  rows.push(h("dt", { text: "Geändert" }), h("dd", { text: formatTime(item.updated_at) }));
  if (item.kind === "login" && item.password_history.length > 0) {
    rows.push(
      h("dt", { text: "Passwort-Historie" }),
      h(
        "dd",
        null,
        h(
          "details",
          null,
          h("summary", { text: `${item.password_history.length} frühere(s) Passwort/Passwörter` }),
          h(
            "ul",
            { class: "history-list" },
            item.password_history
              .slice()
              .reverse()
              .map((entry) =>
                h(
                  "li",
                  null,
                  h("span", { class: "secret", text: entry.password }),
                  " ",
                  h("span", { class: "muted small", text: formatTime(entry.changed_at) }),
                ),
              ),
          ),
        ),
      ),
    );
  }
  card.appendChild(h("h2", { text: item.title }));
  card.appendChild(h("dl", { class: "detail-grid" }, rows));
  if (item.kind === "login" && item.totp_uri) {
    loadTotp(item.id);
  }
  card.appendChild(
    h(
      "div",
      { class: "row compact" },
      h("button", {
        text: "Bearbeiten",
        onClick: () => openItemModal(item.kind, item),
      }),
      h("button", {
        class: "danger",
        text: "Löschen",
        onClick: () => confirmDeleteItem(item),
      }),
    ),
  );
}

async function loadTotp(itemId) {
  const box = $("totp-box");
  if (!box) return;
  try {
    const totp = await invoke("totp_now", { id: itemId });
    if (!$("totp-box")) return;
    clear(box);
    box.appendChild(h("span", { class: "totp-code", text: totp.code }));
    box.appendChild(
      h("span", {
        class: "muted small",
        text: ` noch ${totp.seconds_remaining} s gültig `,
      }),
    );
    box.appendChild(
      h("button", {
        class: "link",
        text: "Kopieren",
        onClick: () => copyText(totp.code, true),
      }),
    );
    box.appendChild(
      h("button", {
        class: "link",
        text: "Aktualisieren",
        onClick: () => loadTotp(itemId),
      }),
    );
  } catch (err) {
    if ($("totp-box")) {
      clear(box);
      box.appendChild(h("span", { class: "error-text", text: errorMessage(err) }));
    }
  }
}

function openFolderManager() {
  const error = h("div", { class: "error-text" });
  const list = h("div", { class: "folder-manager" });

  const renderList = () => {
    clear(list);
    if (state.folders.length === 0) {
      list.appendChild(h("p", { class: "muted", text: "Noch keine Ordner." }));
    }
    const sorted = state.folders
      .map((folder) => ({ folder, path: folderPath(folder.id) || folder.name }))
      .sort((a, b) => a.path.localeCompare(b.path, "de"));
    for (const { folder } of sorted) {
      const name = h("input", { type: "text", value: folder.name });
      const parent = folderOptions("Kein übergeordneter Ordner", folder.parent_id);
      for (const option of parent.options) {
        if (option.value === folder.id) option.disabled = true;
      }
      const save = h("button", {
        type: "button",
        class: "primary",
        text: "Speichern",
        onClick: async () => {
          error.textContent = "";
          try {
            await invoke("update_folder", {
              id: folder.id,
              name: name.value,
              parentId: parent.value,
            });
            await refreshData();
            renderList();
            renderAll();
            toast("Ordner gespeichert.");
          } catch (err) {
            error.textContent = errorMessage(err);
          }
        },
      });
      const remove = h("button", {
        type: "button",
        class: "danger",
        text: "Löschen",
        onClick: async () => {
          error.textContent = "";
          const hint = folder.item_count
            ? ` ${folder.item_count} Eintrag/Einträge verlieren ihre Ordnerzuordnung.`
            : "";
          if (!window.confirm(`Ordner „${folder.name}“ löschen?${hint}`)) return;
          try {
            state.status = await invoke("delete_folder", { id: folder.id });
            if (state.folderFilter === folder.id) state.folderFilter = "";
            await refreshData();
            renderList();
            renderAll();
            toast("Ordner gelöscht.");
          } catch (err) {
            error.textContent = errorMessage(err);
          }
        },
      });
      list.appendChild(
        h(
          "div",
          { class: "folder-row" },
          h("div", { class: "field" }, h("label", { text: "Name" }), name),
          h("div", { class: "field" }, h("label", { text: "Übergeordnet" }), parent),
          h("div", { class: "row compact" }, save, remove),
        ),
      );
    }
  };

  const newName = h("input", { type: "text", placeholder: "Neuer Ordner" });
  const newParent = folderOptions("Kein übergeordneter Ordner", "");
  const addForm = h(
    "form",
    {
      onSubmit: async (event) => {
        event.preventDefault();
        error.textContent = "";
        try {
          await invoke("add_folder", { name: newName.value, parentId: newParent.value });
          newName.value = "";
          await refreshData();
          renderList();
          renderAll();
          toast("Ordner angelegt.");
        } catch (err) {
          error.textContent = errorMessage(err);
        }
      },
    },
    h("h3", { text: "Neuen Ordner anlegen" }),
    h("div", { class: "row" },
      h("div", { class: "field" }, h("label", { text: "Name" }), newName),
      h("div", { class: "field" }, h("label", { text: "Übergeordnet" }), newParent),
    ),
    h("div", { class: "modal-actions" }, h("button", { class: "primary", type: "submit", text: "Anlegen" })),
  );

  renderList();
  const body = h(
    "div",
    null,
    list,
    error,
    addForm,
    h("div", { class: "modal-actions" }, h("button", { type: "button", text: "Schließen", onClick: closeModal })),
  );
  openModal("Ordner verwalten", body);
}

function openItemModal(kind, item) {
  const isEdit = Boolean(item);
  const error = h("div", { class: "error-text" });
  const title = h("input", { type: "text", value: item ? item.title : "" });
  const notes = h("textarea", { value: item ? item.notes : "" });
  const folderSelect = folderOptions(
    "Kein Ordner",
    item && item.folder_id ? item.folder_id : state.folderFilter || "",
  );
  let username = null;
  let password = null;
  let url = null;
  let totp = null;
  let cardholder = null;
  let cardNumber = null;
  let expiryMonth = null;
  let expiryYear = null;
  let cvv = null;
  let brand = null;
  let firstName = null;
  let lastName = null;
  let email = null;
  let phone = null;
  let addressLine1 = null;
  let addressLine2 = null;
  let city = null;
  let postalCode = null;
  let country = null;
  if (kind === "login") {
    username = h("input", { type: "text", value: item ? item.username : "" });
    password = h("input", { type: "password", value: item ? item.password : "", autocomplete: "off" });
    url = h("input", { type: "url", value: item ? item.url : "", placeholder: "https://…" });
    totp = h("input", {
      type: "text",
      value: item ? item.totp_uri : "",
      placeholder: "otpauth://totp/... oder Base32-Secret (optional)",
      autocomplete: "off",
    });
  } else if (kind === "card") {
    cardholder = h("input", { type: "text", value: item && item.card ? item.card.cardholder_name : "" });
    cardNumber = h("input", { type: "text", value: item && item.card ? item.card.number : "", autocomplete: "off" });
    expiryMonth = h("input", {
      type: "number",
      min: 1,
      max: 12,
      value: item && item.card ? item.card.expiry_month : 12,
    });
    expiryYear = h("input", {
      type: "number",
      min: 1900,
      max: 9999,
      value: item && item.card ? item.card.expiry_year : new Date().getFullYear() + 3,
    });
    cvv = h("input", { type: "password", value: item && item.card ? item.card.cvv : "", autocomplete: "off" });
    brand = h("input", { type: "text", value: item && item.card ? item.card.brand : "", placeholder: "z. B. Visa" });
  } else if (kind === "identity") {
    const data = item && item.identity ? item.identity : {};
    firstName = h("input", { type: "text", value: data.first_name || "" });
    lastName = h("input", { type: "text", value: data.last_name || "" });
    email = h("input", { type: "email", value: data.email || "" });
    phone = h("input", { type: "text", value: data.phone || "" });
    addressLine1 = h("input", { type: "text", value: data.address_line1 || "" });
    addressLine2 = h("input", { type: "text", value: data.address_line2 || "" });
    city = h("input", { type: "text", value: data.city || "" });
    postalCode = h("input", { type: "text", value: data.postal_code || "" });
    country = h("input", { type: "text", value: data.country || "" });
  }
  const genBtn =
    kind === "login"
      ? h("button", {
          type: "button",
          text: "Generieren",
          title: "Zufälliges 20-stelliges Passwort mit Symbolen erzeugen",
          onClick: async () => {
            try {
              password.value = await invoke("generate_password", { length: 20, symbols: true });
              password.type = "text";
            } catch (err) {
              error.textContent = errorMessage(err);
            }
          },
        })
      : null;
  const submit = h("button", {
    class: "primary",
    type: "submit",
    text: isEdit ? "Speichern" : "Anlegen",
  });
  const kindTitle = {
    login: "Login",
    note: "Notiz",
    card: "Karte",
    identity: "Identität",
  }[kind] || kind;
  const submitLabel = isEdit ? `Speichern` : `Anlegen`;
  const form = h(
    "form",
    {
      onSubmit: async (event) => {
        event.preventDefault();
        error.textContent = "";
        submit.disabled = true;
        try {
          let result;
          if (kind === "login") {
            const payload = {
              title: title.value,
              username: username.value,
              password: password.value,
              url: url.value,
              notes: notes.value,
              totpInput: totp.value,
              folderId: folderSelect.value,
            };
            if (isEdit) {
              result = await invoke("update_login", { id: item.id, ...payload });
            } else {
              result = await invoke("add_login", payload);
            }
          } else if (kind === "card") {
            const payload = {
              title: title.value,
              cardholderName: cardholder.value,
              number: cardNumber.value,
              expiryMonth: Number(expiryMonth.value),
              expiryYear: Number(expiryYear.value),
              cvv: cvv.value,
              brand: brand.value,
              notes: notes.value,
              folderId: folderSelect.value,
            };
            if (isEdit) {
              result = await invoke("update_card", { id: item.id, ...payload });
            } else {
              result = await invoke("add_card", payload);
            }
          } else if (kind === "identity") {
            const payload = {
              title: title.value,
              firstName: firstName.value,
              lastName: lastName.value,
              email: email.value,
              phone: phone.value,
              addressLine1: addressLine1.value,
              addressLine2: addressLine2.value,
              city: city.value,
              postalCode: postalCode.value,
              country: country.value,
              notes: notes.value,
              folderId: folderSelect.value,
            };
            if (isEdit) {
              result = await invoke("update_identity", { id: item.id, ...payload });
            } else {
              result = await invoke("add_identity", payload);
            }
          } else if (isEdit) {
            result = await invoke("update_note", {
              id: item.id,
              title: title.value,
              notes: notes.value,
              folderId: folderSelect.value,
            });
          } else {
            result = await invoke("add_note", {
              title: title.value,
              notes: notes.value,
              folderId: folderSelect.value,
            });
          }
          closeModal();
          state.status = await invoke("get_status");
          await refreshData();
          state.selectedId = result.id;
          state.selected = result;
          state.tab = "items";
          renderAll();
          toast(isEdit ? "Eintrag gespeichert." : "Eintrag angelegt.");
        } catch (err) {
          error.textContent = errorMessage(err);
        } finally {
          submit.disabled = false;
        }
      },
    },
    h("div", { class: "field" }, h("label", { text: "Titel" }), title),
    h("div", { class: "field" }, h("label", { text: "Ordner" }), folderSelect),
    kind === "login"
      ? [
          h("div", { class: "field" }, h("label", { text: "Benutzername" }), username),
          h(
            "div",
            { class: "field" },
            h("label", { text: "Passwort" }),
            h("div", { class: "row compact" }, password, genBtn),
          ),
          h("div", { class: "field" }, h("label", { text: "URL" }), url),
          h(
            "div",
            { class: "field" },
            h("label", { text: "TOTP (otpauth-URI oder Base32-Secret)" }),
            totp,
          ),
        ]
      : kind === "card"
        ? [
            h("div", { class: "field" }, h("label", { text: "Karteninhaber" }), cardholder),
            h("div", { class: "field" }, h("label", { text: "Kartennummer" }), cardNumber),
            h("div", { class: "row" },
              h("div", { class: "field" }, h("label", { text: "Ablaufmonat (1–12)" }), expiryMonth),
              h("div", { class: "field" }, h("label", { text: "Ablaufjahr" }), expiryYear),
            ),
            h("div", { class: "field" }, h("label", { text: "CVV" }), cvv),
            h("div", { class: "field" }, h("label", { text: "Marke (optional)" }), brand),
          ]
        : kind === "identity"
          ? [
              h("div", { class: "row" },
                h("div", { class: "field" }, h("label", { text: "Vorname" }), firstName),
                h("div", { class: "field" }, h("label", { text: "Nachname" }), lastName),
              ),
              h("div", { class: "row" },
                h("div", { class: "field" }, h("label", { text: "E-Mail" }), email),
                h("div", { class: "field" }, h("label", { text: "Telefon" }), phone),
              ),
              h("div", { class: "field" }, h("label", { text: "Adresse Zeile 1" }), addressLine1),
              h("div", { class: "field" }, h("label", { text: "Adresse Zeile 2 (optional)" }), addressLine2),
              h("div", { class: "row" },
                h("div", { class: "field" }, h("label", { text: "PLZ" }), postalCode),
                h("div", { class: "field" }, h("label", { text: "Stadt" }), city),
              ),
              h("div", { class: "field" }, h("label", { text: "Land" }), country),
            ]
          : null,
    h("div", { class: "field" }, h("label", { text: "Notizen" }), notes),
    error,
    h("div", { class: "modal-actions" },
      h("button", { type: "button", text: "Abbrechen", onClick: closeModal }),
      submit,
    ),
  );
  if (submit.textContent === "Anlegen") submit.textContent = submitLabel;
  openModal(isEdit ? `${kindTitle} bearbeiten` : `Neue(r) ${kindTitle}`, form);
}

async function addAttachment(item) {
  const path = await chooseOpenPath("Anhang auswählen", "Alle Dateien", ["*"]);
  if (!path) return;
  try {
    state.selected = await invoke("add_attachment", { itemId: item.id, path });
    await refreshData();
    renderItemListOnly();
    renderItemDetailOnly();
    toast("Anhang hinzugefügt.");
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

async function downloadAttachment(item, attachment) {
  const path = await chooseSavePath(
    "Anhang speichern",
    attachment.name || "anhang",
    "Alle Dateien",
    ["*"],
  );
  if (!path) return;
  try {
    const bytes = await invoke("download_attachment", {
      itemId: item.id,
      attachmentId: attachment.id,
      path,
    });
    toast(`Anhang gespeichert (${bytes} Bytes).`);
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

async function removeAttachment(item, attachment) {
  if (!window.confirm(`Anhang „${attachment.name}“ wirklich entfernen?`)) return;
  try {
    state.selected = await invoke("remove_attachment", {
      itemId: item.id,
      attachmentId: attachment.id,
    });
    await refreshData();
    renderItemListOnly();
    renderItemDetailOnly();
    toast("Anhang entfernt.");
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

function openPasskeyModal(item) {
  const error = h("div", { class: "error-text" });
  const rpId = h("input", { type: "text", placeholder: "z. B. example.com" });
  const username = h("input", { type: "text", placeholder: "Optional: Benutzername" });
  const credentialId = h("input", { type: "text", placeholder: "Credential-ID (Hex)" });
  const privateKey = h("input", { type: "password", placeholder: "Private Key (Hex, z. B. COSE/PKCS#8)", autocomplete: "off" });
  const userHandle = h("input", { type: "text", placeholder: "Optional: User Handle (Hex)" });
  const algorithm = h("input", { type: "number", value: -7, title: "COSE-Algorithmus, z. B. -7 = ES256, -8 = EdDSA" });
  const signCount = h("input", { type: "number", value: 0, min: 0 });
  const transports = h("input", { type: "text", placeholder: "Optional: internal,hybrid,usb,nfc,ble" });
  const submit = h("button", { class: "primary", type: "submit", text: "Passkey speichern" });
  const form = h(
    "form",
    {
      onSubmit: async (event) => {
        event.preventDefault();
        error.textContent = "";
        submit.disabled = true;
        try {
          state.selected = await invoke("add_passkey", {
            itemId: item.id,
            rpId: rpId.value,
            username: username.value,
            credentialIdHex: credentialId.value,
            privateKeyHex: privateKey.value,
            userHandleHex: userHandle.value,
            algorithm: Number(algorithm.value),
            signCount: Number(signCount.value),
            transports: transports.value,
          });
          closeModal();
          await refreshData();
          renderItemDetailOnly();
          renderItemListOnly();
          toast("Passkey gespeichert.");
        } catch (err) {
          error.textContent = errorMessage(err);
        } finally {
          submit.disabled = false;
        }
      },
    },
    h("p", {
      class: "hint",
      text: "Passkey-Metadaten und der opaque Private Key werden verschlüsselt im Login gespeichert. Die Hex-Eingabe entspricht dem Rohformat des jeweiligen Providers; native Provider erstellen und verwenden ES256-Passkeys über den lokalen Broker.",
    }),
    h("div", { class: "field" }, h("label", { text: "Relying-Party-ID" }), rpId),
    h("div", { class: "field" }, h("label", { text: "Benutzername" }), username),
    h("div", { class: "field" }, h("label", { text: "Credential-ID (Hex)" }), credentialId),
    h("div", { class: "field" }, h("label", { text: "Private Key (Hex)" }), privateKey),
    h("div", { class: "field" }, h("label", { text: "User Handle (Hex, optional)" }), userHandle),
    h("div", { class: "row" },
      h("div", { class: "field" }, h("label", { text: "Algorithmus (COSE)" }), algorithm),
      h("div", { class: "field" }, h("label", { text: "Sign-Counter" }), signCount),
    ),
    h("div", { class: "field" }, h("label", { text: "Transports (kommagetrennt, optional)" }), transports),
    error,
    h("div", { class: "modal-actions" },
      h("button", { type: "button", text: "Abbrechen", onClick: closeModal }),
      submit,
    ),
  );
  openModal("Passkey hinzufügen", form);
}

function confirmDeleteItem(item) {
  const body = h(
    "div",
    null,
    h("p", { text: `Eintrag „${item.title}“ wirklich löschen?` }),
    h("p", {
      class: "hint",
      text: "Die Löschung wird als Tombstone synchronisiert; andere Geräte übernehmen sie beim nächsten Sync.",
    }),
    h("div", { class: "modal-actions" },
      h("button", { text: "Abbrechen", onClick: closeModal }),
      h("button", {
        class: "danger",
        text: "Löschen",
        onClick: async () => {
          try {
            closeModal();
            state.status = await invoke("delete_item", { id: item.id });
            state.selectedId = null;
            state.selected = null;
            await refreshData();
            renderAll();
            toast("Eintrag gelöscht.");
          } catch (err) {
            toast(errorMessage(err), true);
          }
        },
      }),
    ),
  );
  openModal("Eintrag löschen", body);
}

// ---------------------------------------------------------------------------
// Sync & devices, pairing, peers
// ---------------------------------------------------------------------------

function renderSyncTab(screen) {
  const status = state.status;
  // Devices
  const rows = status.devices.map((device) =>
    h(
      "tr",
      null,
      h("td", null,
        h("strong", { text: device.name }),
        device.is_local ? h("span", { class: "badge ok", text: "dieses Gerät" }) : null,
        h("div", { class: "mono muted", text: device.id, title: device.id }),
      ),
      h("td", null,
        h("span", {
          class: device.status === "active" ? "badge ok" : "badge danger",
          text: device.status === "active" ? "aktiv" : "widerrufen",
        }),
      ),
      h("td", null,
        device.status === "active" && !device.is_local
          ? h("button", {
              class: "danger",
              text: "Widerrufen",
              onClick: () => openRevokeModal(device),
            })
          : h("span", { class: "muted small", text: "-" }),
      ),
    ),
  );
  screen.appendChild(
    h(
      "div",
      { class: "card" },
      h("h2", { text: "Geräte" }),
      h("p", {
        class: "muted",
        text: `Lokales Gerät: ${status.device_name} · Epoche ${status.epoch ?? "-"} · Geräteliste-Revision ${status.vault_id ? "" : ""}`,
      }),
      h(
        "table",
        { class: "device-table" },
        h("thead", null, h("tr", null, h("th", { text: "Gerät" }), h("th", { text: "Status" }), h("th", { text: "Aktion" }))),
        h("tbody", null, rows.length ? rows : h("tr", null, h("td", { colspan: 3, class: "muted", text: "Keine Geräte." }))),
      ),
      h("p", {
        class: "hint",
        text: "Ein Widerruf erhöht die Epoche und rotiert RootKey, VaultKey und alle ItemKeys. Andere aktive Geräte erhalten die neuen Schlüssel beim nächsten Sync.",
      }),
    ),
  );

  // Pairing card
  const inviteContainer = h("div", { id: "invite-panel" });
  screen.appendChild(
    h(
      "div",
      { class: "card" },
      h("h2", { text: "Neues Gerät paaren" }),
      inviteContainer,
    ),
  );
  renderInvitePanelInto(inviteContainer);

  // Peers
  const peerContainer = h(
    "div",
    null,
    status.peers.length === 0
      ? h("p", { class: "muted", text: "Noch keine Sync-Peers. Nach einem Pairing wird der Peer automatisch eingetragen; du kannst auch manuell einen Peer hinzufügen." })
      : status.peers.map((peer) =>
          h(
            "div",
            { class: "peer-row" },
            h("div", { class: "row" },
              h("div", null,
                h("strong", { text: peer.label }),
                h("div", { class: "mono muted", text: `Endpoint: ${peer.endpoint_id}` }),
                h("div", { class: "mono muted", text: peer.addresses.length ? peer.addresses.join(", ") : "Adressen: mDNS/Discovery" }),
              ),
              h("button", {
                class: "danger",
                text: "Entfernen",
                onClick: async () => {
                  try {
                    state.status = await invoke("remove_peer", { id: peer.id });
                    renderAll();
                  } catch (err) {
                    toast(errorMessage(err), true);
                  }
                },
              }),
            ),
          ),
        ),
    h(
      "form",
      {
        style: undefined,
        onSubmit: async (event) => {
          event.preventDefault();
          const form = event.currentTarget;
          const label = form.querySelector("[name=peer-label]").value;
          const endpointId = form.querySelector("[name=peer-endpoint]").value;
          const addresses = form.querySelector("[name=peer-addresses]").value;
          try {
            state.status = await invoke("add_peer", {
              label,
              endpointId,
              addressesText: addresses,
            });
            renderAll();
            toast("Peer hinzugefügt.");
          } catch (err) {
            toast(errorMessage(err), true);
          }
        },
      },
      h("h3", { text: "Peer hinzufügen" }),
      h("div", { class: "row" },
        h("div", { class: "field" }, h("label", { text: "Bezeichnung" }), h("input", { name: "peer-label", type: "text", placeholder: "z. B. Handy" })),
        h("div", { class: "field" }, h("label", { text: "Endpoint-ID" }), h("input", { name: "peer-endpoint", type: "text", placeholder: "iroh Endpoint-ID" })),
      ),
      h("div", { class: "field" },
        h("label", { text: "Adresshinweise (optional, eine Zeile pro Eintrag)" }),
        h("textarea", { name: "peer-addresses", placeholder: "ip:192.168.1.20:4444\nrelay:https://relay.example" }),
        h("p", { class: "hint", text: "Ohne Adresse wird der Peer per mDNS/Discovery über seine Endpoint-ID gesucht. Die Endpoint-ID findest du unter Einstellungen." }),
      ),
      h("div", { class: "modal-actions" }, h("button", { class: "primary", type: "submit", text: "Peer speichern" })),
    ),
  );
  screen.appendChild(
    h(
      "div",
      { class: "card" },
      h("h2", { text: "Sync-Peers" }),
      peerContainer,
    ),
  );

  // Last sync
  const last = status.last_sync;
  screen.appendChild(
    h(
      "div",
      { class: "card" },
      h("h2", { text: "Letzter Sync" }),
      last
        ? h("div", null,
            h("span", { class: last.ok ? "badge ok" : "badge danger", text: last.ok ? "Erfolgreich" : "Fehlgeschlagen" }),
            h("p", { class: "mono small", text: formatTime(last.at) }),
            h("p", { text: last.message }),
            h("p", { class: "muted small", text: `${last.peers_ok} Peer(s) ok, ${last.peers_failed} fehlgeschlagen, ${last.conflicts} Konflikt(e)` }),
          )
        : h("p", { class: "muted", text: "Noch nicht synchronisiert. Der Tray-Agent synchronisiert automatisch im konfigurierten Intervall, sobald Peers eingetragen sind." }),
    ),
  );
}

function buildInvitePanel() {
  const invite = state.pairing?.invite;
  if (!invite) {
    return h(
      "div",
      null,
      h("p", {
        class: "muted",
        text: "Erzeuge eine Einladung, zeige sie dem neuen Gerät als QR-Code oder kopiere den Text. Die Einladung ist 10 Minuten gültig und nur einmal verwendbar.",
      }),
      h("button", {
        class: "primary",
        text: "Einladung erzeugen",
        disabled: state.inviteBusy || state.status.syncing,
        onClick: async () => {
          state.inviteBusy = true;
          renderInvitePanelOnly();
          try {
            const view = await invoke("create_invite");
            state.pairing = { ...(state.pairing || {}), invite: view };
            toast("Einladung erstellt.");
          } catch (err) {
            toast(errorMessage(err), true);
          } finally {
            state.inviteBusy = false;
            renderInvitePanelOnly();
          }
        },
      }),
    );
  }
  const qr = invite.qr_svg
    ? h("img", {
        class: "qr",
        alt: "QR-Code mit Pairing-Einladung",
        src: `data:image/svg+xml;charset=utf-8,${encodeURIComponent(invite.qr_svg)}`,
      })
    : h("p", { class: "muted", text: "QR-Code konnte nicht erzeugt werden; bitte Text verwenden." });

  const children = [
    h("p", { class: "muted", text: "Einladung auf dem neuen Gerät unter „Mit Einladung paaren“ einfügen oder QR-Code scannen." }),
    h("div", { class: "row" },
      qr,
      h("div", null,
        h("div", { class: "field" },
          h("label", { text: `Gültig bis ${formatTime(invite.expires_at)}` }),
          h("textarea", { class: "invite-text", readOnly: true, value: invite.invite_text }),
        ),
        h("button", { text: "Einladung kopieren", onClick: () => copyText(invite.invite_text) }),
        h("p", { class: "hint mono", text: `Endpoint-ID dieses Geräts: ${invite.endpoint_id}` }),
      ),
    ),
  ];

  if (invite.pending) {
    children.push(h("hr"));
    children.push(h("h3", { text: `Neues Gerät: ${invite.pending.joiner_name}` }));
    children.push(h("p", { class: "muted", text: "SAS vergleichen – er muss auf beiden Geräten identisch sein:" }));
    children.push(h("div", { class: "sas", text: invite.pending.sas }));
    children.push(h("p", { class: "mono muted", text: `Geräte-ID: ${invite.pending.joiner_device}` }));
    if (invite.confirmed) {
      children.push(h("div", { class: "warning-box", text: "SAS bestätigt. Warte auf die Übernahme des Pairing-Bundles durch das neue Gerät…" }));
    } else {
      const sasInput = h("input", {
        type: "text",
        inputMode: "numeric",
        maxlength: 8,
        placeholder: "8 Ziffern vom neuen Gerät",
        autocomplete: "off",
      });
      children.push(
        h("div", { class: "field" }, h("label", { text: "SAS vom neuen Gerät" }), sasInput),
        h("div", { class: "row compact" },
          h("button", {
            class: "primary",
            text: state.inviteBusy ? "Warte auf Abschluss…" : "SAS bestätigen & Paarung abschließen",
            disabled: state.inviteBusy,
            onClick: async () => {
              state.inviteBusy = true;
              renderInvitePanelOnly();
              try {
                const status = await invoke("confirm_invite", { sas: sasInput.value.trim() });
                state.status = status;
                state.pairing = await invoke("get_pairing_state");
                await refreshData();
                toast("Gerät erfolgreich gepaart.");
                renderAll();
              } catch (err) {
                toast(errorMessage(err), true);
                renderInvitePanelOnly();
              } finally {
                state.inviteBusy = false;
                if (state.tab === "sync") renderInvitePanelOnly();
              }
            },
          }),
        ),
      );
    }
  } else {
    children.push(h("p", { class: "muted", text: "Warte auf Verbindung des neuen Geräts…" }));
  }

  children.push(
    h("div", { class: "modal-actions" },
      h("button", {
        text: "Einladung abbrechen",
        disabled: state.inviteBusy,
        onClick: async () => {
          state.inviteBusy = true;
          try {
            state.status = await invoke("cancel_invite");
            state.pairing = await invoke("get_pairing_state");
            toast("Einladung abgebrochen.");
          } catch (err) {
            toast(errorMessage(err), true);
          } finally {
            state.inviteBusy = false;
            renderAll();
          }
        },
      }),
    ),
  );
  return h("div", null, children);
}

function renderInvitePanelInto(container) {
  clear(container);
  container.appendChild(buildInvitePanel());
}

function renderInvitePanelOnly() {
  const panel = $("invite-panel");
  if (panel) renderInvitePanelInto(panel);
  renderHeader();
}

function openRevokeModal(device) {
  const error = h("div", { class: "error-text" });
  const pass = h("input", { type: "password", autocomplete: "current-password" });
  const recovery = h("input", { type: "text", placeholder: "XXXX-XXXX-…", autocomplete: "off" });
  const submit = h("button", { class: "danger", type: "submit", text: "Gerät widerrufen & Schlüssel rotieren" });
  const form = h(
    "form",
    {
      onSubmit: async (event) => {
        event.preventDefault();
        error.textContent = "";
        submit.disabled = true;
        submit.textContent = "Rotiere Schlüssel (Argon2id)…";
        try {
          const status = await invoke("revoke_device", {
            deviceId: device.id,
            passphrase: pass.value,
            recoveryCode: recovery.value,
          });
          state.status = status;
          state.pairing = await invoke("get_pairing_state");
          await refreshData();
          closeModal();
          renderAll();
          toast(`Gerät „${device.name}“ widerrufen; neue Epoche ${status.epoch}.`);
        } catch (err) {
          error.textContent = errorMessage(err);
        } finally {
          submit.disabled = false;
          submit.textContent = "Gerät widerrufen & Schlüssel rotieren";
        }
      },
    },
    h("p", { text: `Gerät „${device.name}“ (${shortId(device.id, 16)}) widerrufen?` }),
    h("div", { class: "warning-box", text: "Der Widerruf entfernt das Gerät aus der Vertrauensliste und rotiert RootKey, VaultKey und alle ItemKeys. Das Gerät kann zukünftige Daten nicht mehr entschlüsseln; bereits heruntergeladene Daten bleiben auf dem Gerät." }),
    h("div", { class: "field" }, h("label", { text: "Deine Master-Passphrase (zur Bestätigung)" }), pass),
    h("div", { class: "field" },
      h("label", { text: "Recovery-Code (für neues Root-Key-Wrapping)" }),
      recovery,
      h("p", { class: "hint", text: "Erforderlich, damit der Recovery-Code auch nach der Rotation gültig bleibt." }),
    ),
    error,
    h("div", { class: "modal-actions" },
      h("button", { type: "button", text: "Abbrechen", onClick: closeModal }),
      submit,
    ),
  );
  openModal("Gerät widerrufen", form);
}

// ---------------------------------------------------------------------------
// Backup, import and export
// ---------------------------------------------------------------------------

async function chooseOpenPath(title, filterName, extensions) {
  try {
    return await invoke("pick_open_file", { title, filterName, extensions });
  } catch (err) {
    toast(errorMessage(err), true);
    return null;
  }
}

async function chooseSavePath(title, defaultName, filterName, extensions) {
  try {
    return await invoke("pick_save_file", { title, defaultName, filterName, extensions });
  } catch (err) {
    toast(errorMessage(err), true);
    return null;
  }
}

function timestampForFile() {
  return new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
}

function renderTransfersTab(screen) {
  // --- Encrypted backup ---------------------------------------------------
  const backupStatus = h("p", { class: "hint" });
  const saveBackupBtn = h("button", {
    class: "primary",
    text: "Verschlüsseltes Backup speichern…",
    onClick: async () => {
      const path = await chooseSavePath(
        "Safeky-Backup speichern",
        `safeky-backup-${timestampForFile()}.safeky`,
        "Safeky Backup",
        ["safeky"],
      );
      if (!path) return;
      saveBackupBtn.disabled = true;
      try {
        const info = await invoke("export_backup_to", { path });
        backupStatus.textContent = `Backup gespeichert: ${info.path} (${info.bytes} Bytes, ${info.item_count} Einträge, ${info.folder_count} Ordner)`;
        toast("Backup gespeichert.");
      } catch (err) {
        toast(errorMessage(err), true);
      } finally {
        saveBackupBtn.disabled = false;
      }
    },
  });
  screen.appendChild(
    h(
      "div",
      { class: "card" },
      h("h2", { text: "Verschlüsseltes Backup (.safeky)" }),
      h("p", {
        class: "muted",
        text: "Das Backup ist der vollständige verschlüsselte Vault-Container. Bewahre es getrennt von der Passphrase auf – ohne Passphrase, Recovery-Code oder Backup ist der Vault nicht wiederherstellbar.",
      }),
      h(
        "div",
        { class: "row compact" },
        saveBackupBtn,
        h("button", {
          text: "Backup wiederherstellen…",
          onClick: () => openRestoreBackupModal(),
        }),
        h("button", {
          text: "Backup zusammenführen…",
          onClick: () => openMergeBackupModal(),
        }),
      ),
      backupStatus,
    ),
  );

  // --- Import -------------------------------------------------------------
  const importPath = h("input", { type: "text", placeholder: "Datei auswählen…", readOnly: true });
  const importFormat = h(
    "select",
    null,
    h("option", { value: "bitwarden-json", text: "Bitwarden JSON (unverschlüsselt oder passwortgeschützt)" }),
    h("option", { value: "csv", text: "CSV (Chrome/Edge, LastPass, 1Password, generisch)" }),
    h("option", { value: "1pux", text: "1Password 1PUX" }),
    h("option", { value: "kdbx", text: "KeePass KDBX (Passwort/Keyfile)" }),
  );
  const keyfilePath = h("input", { type: "text", placeholder: "Optional: Keyfile für KDBX", readOnly: true });
  const importPassword = h("input", { type: "password", placeholder: "Passwort für KDBX / verschlüsseltes Bitwarden-JSON", autocomplete: "off" });
  const importResult = h("div");
  const importBtn = h("button", {
    class: "primary",
    text: "Vorschau anzeigen",
    onClick: async () => {
      importResult.textContent = "";
      if (!importPath.value) {
        toast("Bitte zuerst eine Importdatei wählen.", true);
        return;
      }
      importBtn.disabled = true;
      try {
        const preview = await invoke("preview_import", {
          path: importPath.value,
          format: importFormat.value,
          keyfilePath: keyfilePath.value,
          password: importPassword.value,
        });
        clear(importResult);
        importResult.appendChild(
          h(
            "div",
            { class: "card flat" },
            h("h3", { text: "Importvorschau" }),
            h("p", {
              text: `${preview.items_count} Einträge, ${preview.folders_count} Quellordner, ${preview.attachments_count || 0} Anhänge, ${preview.warnings.length} Warnung(en), ${preview.duplicate_hints} mögliche Dublette(n).`,
            }),
            preview.sample_titles.length
              ? h("p", { class: "muted", text: `Beispiele: ${preview.sample_titles.join(", ")}` })
              : null,
            preview.warnings.length
              ? h(
                  "ul",
                  { class: "warning-box" },
                  preview.warnings.slice(0, 12).map((warning) => h("li", { text: warning })),
                )
              : null,
            h("p", {
              class: "hint",
              text: "Der Import legt einen eigenen Ordner an und überschreibt keine bestehenden Einträge.",
            }),
            h(
              "div",
              { class: "modal-actions" },
              h("button", {
                class: "primary",
                text: "Importieren",
                onClick: async () => {
                  try {
                    const summary = await invoke("import_file", {
                      path: importPath.value,
                      format: importFormat.value,
                      keyfilePath: keyfilePath.value,
                      password: importPassword.value,
                    });
                    state.status = summary.status;
                    await refreshData();
                    renderHeader();
                    clear(importResult);
                    importResult.appendChild(
                      h(
                        "div",
                        { class: "card flat" },
                        h("h3", { text: "Import abgeschlossen" }),
                        h("p", {
                          text: `${summary.imported} Einträge in den Ordner „${summary.folder_name}“ importiert${summary.attachments_imported ? ` (${summary.attachments_imported} Anhänge)` : ""}.`,
                        }),
                        summary.warnings.length
                          ? h(
                              "ul",
                              { class: "warning-box" },
                              summary.warnings.map((warning) => h("li", { text: warning })),
                            )
                          : null,
                      ),
                    );
                    toast(`${summary.imported} Einträge importiert.`);
                  } catch (err) {
                    toast(errorMessage(err), true);
                  }
                },
              }),
              h("button", {
                text: "Abbrechen",
                onClick: () => clear(importResult),
              }),
            ),
          ),
        );
      } catch (err) {
        importResult.appendChild(h("div", { class: "error-text", text: errorMessage(err) }));
      } finally {
        importBtn.disabled = false;
      }
    },
  });
  const pickKeyfileBtn = h("button", {
    type: "button",
    text: "Keyfile wählen…",
    onClick: async () => {
      const path = await chooseOpenPath("KDBX-Keyfile wählen", "Alle Dateien", ["key", "keyx", "txt", "*"]);
      if (path) keyfilePath.value = path;
    },
  });
  const pickImportBtn = h("button", {
    type: "button",
    text: "Datei wählen…",
    onClick: async () => {
      const path = await chooseOpenPath("Importdatei wählen", "Importdateien", [
        "json",
        "csv",
        "1pux",
        "kdbx",
        "*",
      ]);
      if (path) {
        importPath.value = path;
        const lower = path.toLowerCase();
        if (lower.endsWith(".json")) importFormat.value = "bitwarden-json";
        else if (lower.endsWith(".csv")) importFormat.value = "csv";
        else if (lower.endsWith(".1pux")) importFormat.value = "1pux";
        else if (lower.endsWith(".kdbx")) importFormat.value = "kdbx";
      }
    },
  });
  screen.appendChild(
    h(
      "div",
      { class: "card" },
      h("h2", { text: "Import aus anderen Passwort-Managern" }),
      h("p", {
        class: "muted",
        text: "Alle Importe laufen lokal und offline. Es wird eine Vorschau mit Warnungen und Dublettenhinweisen angezeigt, bevor importiert wird.",
      }),
      h("div", { class: "row" },
        h("div", { class: "field" }, h("label", { text: "Datei" }), h("div", { class: "row compact" }, importPath, pickImportBtn)),
        h("div", { class: "field" }, h("label", { text: "Format" }), importFormat),
      ),
      h("div", { class: "row" },
        h("div", { class: "field" }, h("label", { text: "KDBX-Keyfile (optional)" }), h("div", { class: "row compact" }, keyfilePath, pickKeyfileBtn)),
        h("div", { class: "field" }, h("label", { text: "Passwort (KDBX / verschlüsseltes Bitwarden-JSON)" }), importPassword),
      ),
      h("div", { class: "modal-actions" }, importBtn),
      importResult,
    ),
  );

  // --- Plaintext export ---------------------------------------------------
  const exportPath = h("input", { type: "text", placeholder: "Zieldatei wählen…", readOnly: true });
  const exportFormat = h(
    "select",
    null,
    h("option", { value: "bitwarden-json", text: "Bitwarden JSON" }),
    h("option", { value: "csv", text: "CSV" }),
  );
  const exportPassphrase = h("input", { type: "password", placeholder: "Master-Passphrase zur Bestätigung", autocomplete: "current-password" });
  const exportResult = h("div");
  const exportBtn = h("button", {
    class: "danger",
    text: "Klartext exportieren",
    onClick: async () => {
      exportResult.textContent = "";
      if (!exportPath.value) {
        toast("Bitte zuerst eine Zieldatei wählen.", true);
        return;
      }
      if (!exportPassphrase.value) {
        toast("Bitte die Master-Passphrase zur Bestätigung eingeben.", true);
        return;
      }
      exportBtn.disabled = true;
      try {
        const result = await invoke("export_plaintext", {
          path: exportPath.value,
          format: exportFormat.value,
          passphrase: exportPassphrase.value,
        });
        exportPassphrase.value = "";
        clear(exportResult);
        exportResult.appendChild(
          h(
            "div",
            null,
            h("p", { text: `Export geschrieben: ${result.path} (${result.bytes} Bytes).` }),
            result.warnings.length
              ? h("ul", { class: "warning-box" }, result.warnings.map((warning) => h("li", { text: warning })))
              : null,
          ),
        );
        toast("Klartext-Export geschrieben.");
      } catch (err) {
        exportResult.appendChild(h("div", { class: "error-text", text: errorMessage(err) }));
      } finally {
        exportBtn.disabled = false;
      }
    },
  });
  const pickExportBtn = h("button", {
    type: "button",
    text: "Ziel wählen…",
    onClick: async () => {
      const format = exportFormat.value;
      const extension = format === "csv" ? "csv" : "json";
      const path = await chooseSavePath(
        "Klartext-Export speichern",
        `safeky-export-${timestampForFile()}.${extension}`,
        format === "csv" ? "CSV" : "JSON",
        [extension],
      );
      if (path) exportPath.value = path;
    },
  });
  screen.appendChild(
    h(
      "div",
      { class: "card" },
      h("h2", { text: "Klartext-Export" }),
      h("div", {
        class: "warning-box",
        text: "Klartext-Exporte enthalten Passwörter, TOTP-Secrets und Passkeys unverschlüsselt. Nur nach erneuter Passphrase-Bestätigung, sicher löschen und nicht in Backups oder Cloud-Speichern liegen lassen.",
      }),
      h("div", { class: "row" },
        h("div", { class: "field" }, h("label", { text: "Format" }), exportFormat),
        h("div", { class: "field" }, h("label", { text: "Zieldatei" }), h("div", { class: "row compact" }, exportPath, pickExportBtn)),
      ),
      h("div", { class: "field" }, h("label", { text: "Master-Passphrase" }), exportPassphrase),
      h("div", { class: "modal-actions" }, exportBtn),
      exportResult,
    ),
  );
}

function openRestoreBackupModal() {
  const error = h("div", { class: "error-text" });
  const pathInput = h("input", { type: "text", placeholder: "Backup-Datei (.safeky)", readOnly: true });
  const pickBtn = h("button", {
    type: "button",
    text: "Datei wählen…",
    onClick: async () => {
      const path = await chooseOpenPath("Backup-Datei wählen", "Safeky Backup", ["safeky"]);
      if (path) pathInput.value = path;
    },
  });
  const pass = h("input", { type: "password", placeholder: "Backup-Passphrase", autocomplete: "off" });
  const recovery = h("input", { type: "text", placeholder: "oder Recovery-Code", autocomplete: "off" });
  const submit = h("button", { class: "primary", type: "submit", text: "Backup wiederherstellen" });
  const unlocked = state.status && state.status.unlocked;
  const form = h(
    "form",
    {
      onSubmit: async (event) => {
        event.preventDefault();
        error.textContent = "";
        if (!pathInput.value) {
          error.textContent = "Bitte eine Backup-Datei wählen.";
          return;
        }
        submit.disabled = true;
        submit.textContent = "Prüfe und stelle wieder her…";
        try {
          const status = await invoke("restore_backup", {
            path: pathInput.value,
            passphrase: pass.value,
            recoveryCode: recovery.value,
          });
          state.status = status;
          state.tab = "items";
          state.selectedId = null;
          state.selected = null;
          await refreshData();
          closeModal();
          renderAll();
          toast("Backup wiederhergestellt und entsperrt.");
        } catch (err) {
          error.textContent = errorMessage(err);
        } finally {
          submit.disabled = false;
          submit.textContent = "Backup wiederherstellen";
        }
      },
    },
    unlocked
      ? h("div", {
          class: "warning-box",
          text: "Der aktuelle lokale Vault wird durch das Backup ersetzt. Nicht synchronisierte lokale Änderungen gehen verloren. Der Sync-Store bleibt nur erhalten, wenn Schlüssel und Epoche des Backups dazu passen; sonst wird ein neuer Sync-Store angelegt.",
        })
      : null,
    h("div", { class: "field" }, h("label", { text: "Backup-Datei" }), h("div", { class: "row compact" }, pathInput, pickBtn)),
    h("div", { class: "field" }, h("label", { text: "Passphrase des Backups" }), pass),
    h("div", { class: "field" },
      h("label", { text: "Oder Recovery-Code des Backups" }),
      recovery,
      h("p", { class: "hint", text: "Wenn ein Recovery-Code angegeben ist, wird er zur Entsperrung verwendet. Für spätere Schlüsselrotationen sollte die Passphrase bekannt sein." }),
    ),
    error,
    h("div", { class: "modal-actions" },
      h("button", { type: "button", text: "Abbrechen", onClick: closeModal }),
      submit,
    ),
  );
  openModal("Backup wiederherstellen", form);
}

function openMergeBackupModal() {
  const error = h("div", { class: "error-text" });
  const pathInput = h("input", { type: "text", placeholder: "Backup-Datei (.safeky)", readOnly: true });
  const pickBtn = h("button", {
    type: "button",
    text: "Datei wählen…",
    onClick: async () => {
      const path = await chooseOpenPath("Backup-Datei wählen", "Safeky Backup", ["safeky"]);
      if (path) pathInput.value = path;
    },
  });
  const pass = h("input", { type: "password", placeholder: "Backup-Passphrase", autocomplete: "off" });
  const recovery = h("input", { type: "text", placeholder: "oder Recovery-Code", autocomplete: "off" });
  const preferNewer = h("input", { type: "checkbox" });
  const previewBox = h("div");
  const mergeBtn = h("button", { class: "primary", type: "button", text: "Zusammenführen", disabled: true });
  const previewBtn = h("button", {
    type: "button",
    text: "Vorschau",
    onClick: async () => {
      error.textContent = "";
      previewBox.textContent = "";
      if (!pathInput.value) {
        error.textContent = "Bitte eine Backup-Datei wählen.";
        return;
      }
      previewBtn.disabled = true;
      try {
        const preview = await invoke("preview_backup", {
          path: pathInput.value,
          passphrase: pass.value,
          recoveryCode: recovery.value,
        });
        clear(previewBox);
        previewBox.appendChild(
          h(
            "div",
            { class: "card flat" },
            h("h3", { text: `Backup: ${preview.vault_name}` }),
            h("p", {
              class: "mono small",
              text: `Vault-ID ${preview.vault_id} · Epoche ${preview.vault_epoch} · ${preview.item_count} Einträge, ${preview.folder_count} Ordner`,
            }),
            preview.merge_possible
              ? h("div", null,
                  h("p", {
                    text: `${preview.add_count} neue Einträge · ${preview.newer_count} im Backup neuer · ${preview.conflict_count} abweichende/ältere (werden ohne Option nicht überschrieben) · ${preview.identical_count} identisch`,
                  }),
                  preview.conflict_titles.length
                    ? h("p", { class: "muted small", text: `Abweichend: ${preview.conflict_titles.join(", ")}` })
                    : null,
                )
              : h("p", { class: "muted", text: "Kein Vault entsperrt; Zusammenführen erst nach dem Entsperren möglich." }),
          ),
        );
        mergeBtn.disabled = !preview.merge_possible;
      } catch (err) {
        error.textContent = errorMessage(err);
      } finally {
        previewBtn.disabled = false;
      }
    },
  });
  mergeBtn.addEventListener("click", async () => {
    error.textContent = "";
    mergeBtn.disabled = true;
    try {
      const result = await invoke("merge_backup", {
        path: pathInput.value,
        passphrase: pass.value,
        recoveryCode: recovery.value,
        preferNewer: preferNewer.checked,
      });
      state.status = result.status;
      await refreshData();
      closeModal();
      renderAll();
      const conflictText = result.conflicts.length
        ? `, ${result.conflicts.length} Konflikt(e): ${result.conflicts.slice(0, 5).join(", ")}`
        : "";
      toast(
        `Zusammengeführt: ${result.added} neu, ${result.updated} aktualisiert, ${result.skipped} unverändert${conflictText}`,
        result.conflicts.length > 0,
      );
    } catch (err) {
      error.textContent = errorMessage(err);
      mergeBtn.disabled = false;
    }
  });
  const form = h(
    "form",
    {
      onSubmit: (event) => {
        event.preventDefault();
        previewBtn.click();
      },
    },
    h("p", {
      class: "muted",
      text: "Führt ein Backup mit dem aktuell entsperrten Vault zusammen. Neue Einträge werden ergänzt, identische übersprungen; abweichende Einträge werden nur mit der Option „neuere Version übernehmen“ aktualisiert, sonst als Konflikt gemeldet.",
    }),
    h("div", { class: "field" }, h("label", { text: "Backup-Datei" }), h("div", { class: "row compact" }, pathInput, pickBtn)),
    h("div", { class: "field" }, h("label", { text: "Passphrase des Backups" }), pass),
    h("div", { class: "field" }, h("label", { text: "Oder Recovery-Code des Backups" }), recovery),
    h("label", { class: "row compact" }, preferNewer, h("span", { text: "Bei gleicher ID die neuere Backup-Version übernehmen" })),
    h("div", { class: "modal-actions" }, previewBtn, mergeBtn),
    error,
    previewBox,
    h("div", { class: "modal-actions" },
      h("button", { type: "button", text: "Schließen", onClick: closeModal }),
    ),
  );
  openModal("Backup zusammenführen", form);
}

// ---------------------------------------------------------------------------
// Conflicts
// ---------------------------------------------------------------------------

function renderConflictsTab(screen) {
  if (state.conflicts.length === 0) {
    screen.appendChild(
      h(
        "div",
        { class: "card" },
        h("h2", { text: "Keine Konflikte" }),
        h("p", {
          class: "muted",
          text: "Gleichzeitige Offline-Änderungen an demselben Feld oder Löschen vs. Bearbeiten werden hier sichtbar und niemals still überschrieben.",
        }),
      ),
    );
    return;
  }
  screen.appendChild(
    h("div", { class: "card" },
      h("h2", { text: `Konflikte (${state.conflicts.length})` }),
      h("p", { class: "muted", text: "Wähle für jedes konfliktbehaftete Feld einen Wert oder entscheide bei einem Lösch-/Bearbeiten-Konflikt, ob der Eintrag bleibt oder gelöscht wird." }),
    ),
  );
  for (const conflict of state.conflicts) {
    const card = h("div", { class: "conflict-card" });
    card.appendChild(h("h3", { text: conflict.title }));
    card.appendChild(h("p", { class: "mono muted small", text: `Item-ID: ${conflict.item_id}` }));
    if (conflict.lifecycle_conflict) {
      card.appendChild(h("div", { class: "warning-box", text: "Lösch-/Bearbeiten-Konflikt: Ein Gerät hat gelöscht, ein anderes gleichzeitig bearbeitet." }));
      card.appendChild(
        h("div", { class: "row compact" },
          h("button", {
            class: "primary",
            text: "Eintrag behalten (wiederherstellen)",
            onClick: async () => {
              try {
                state.status = await invoke("resolve_conflict_lifecycle", { itemId: conflict.item_id, keep: true });
                await refreshData();
                renderAll();
                toast("Konflikt aufgelöst: Eintrag behalten.");
              } catch (err) {
                toast(errorMessage(err), true);
              }
            },
          }),
          h("button", {
            class: "danger",
            text: "Endgültig löschen",
            onClick: async () => {
              try {
                state.status = await invoke("resolve_conflict_lifecycle", { itemId: conflict.item_id, keep: false });
                await refreshData();
                renderAll();
                toast("Konflikt aufgelöst: Eintrag gelöscht.");
              } catch (err) {
                toast(errorMessage(err), true);
              }
            },
          }),
        ),
      );
    }
    for (const field of conflict.fields) {
      card.appendChild(h("h3", { text: `Feld: ${field.name}` }));
      field.values.forEach((value, index) => {
        card.appendChild(
          h(
            "div",
            { class: "conflict-option" },
            h("span", { class: "value", text: value }),
            h("button", {
              text: "Diesen Wert wählen",
              onClick: async () => {
                try {
                  state.status = await invoke("resolve_conflict_field", {
                    itemId: conflict.item_id,
                    field: field.name,
                    index,
                  });
                  await refreshData();
                  renderAll();
                  toast("Feldkonflikt aufgelöst.");
                } catch (err) {
                  toast(errorMessage(err), true);
                }
              },
            }),
          ),
        );
      });
    }
    screen.appendChild(card);
  }
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

function renderSettingsTab(screen) {
  const status = state.status;
  const error = h("div", { class: "error-text" });
  const deviceName = h("input", { type: "text", value: status.device_name });
  const relays = h("textarea", {
    placeholder: "https://relay.example.org\n(leer = kein Relay, nur LAN/Direkt/mDNS)",
    value: status.relays.join("\n"),
  });
  const interval = h("input", {
    type: "number",
    min: "0",
    max: "86400",
    value: String(status.sync_interval_secs),
  });
  const autoLock = h("input", {
    type: "number",
    min: "0",
    max: "1440",
    value: String(status.auto_lock_minutes ?? 15),
  });
  const theme = h(
    "select",
    { value: localStorage.getItem("safeky-theme") || "system" },
    h("option", { value: "system", text: "System" }),
    h("option", { value: "light", text: "Hell" }),
    h("option", { value: "dark", text: "Dunkel" }),
    h("option", { value: "high-contrast", text: "Hoher Kontrast" }),
  );
  theme.value = localStorage.getItem("safeky-theme") || "system";
  theme.addEventListener("change", () => applyTheme(theme.value));
  const submit = h("button", { class: "primary", type: "submit", text: "Einstellungen speichern" });
  screen.appendChild(
    h(
      "div",
      { class: "card" },
      h("h2", { text: "Einstellungen" }),
      h(
        "form",
        {
          onSubmit: async (event) => {
            event.preventDefault();
            error.textContent = "";
            submit.disabled = true;
            try {
              const relayList = relays.value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
              state.status = await invoke("update_settings", {
                deviceName: deviceName.value,
                relays: relayList,
                syncIntervalSecs: Number(interval.value) || 0,
                autoLockMinutes: Number(autoLock.value) || 0,
              });
              renderAll();
              toast("Einstellungen gespeichert.");
            } catch (err) {
              error.textContent = errorMessage(err);
            } finally {
              submit.disabled = false;
            }
          },
        },
        h("div", { class: "field" }, h("label", { text: "Gerätename" }), deviceName),
        h("div", { class: "field" },
          h("label", { text: "Custom-Relays (eine URL pro Zeile, optional)" }),
          relays,
          h("p", { class: "hint", text: "Kein N0-Preset und kein Standard-Relay: Ohne Eintrag bleibt der Transport auf LAN/Direktverbindungen und mDNS beschränkt." }),
        ),
        h("div", { class: "field" },
          h("label", { text: "Automatischer Hintergrund-Sync (Sekunden, 0 = aus)" }),
          interval,
          h("p", { class: "hint", text: "Der Tray-Agent synchronisiert bei entsperrtem Vault und konfigurierten Peers automatisch im Hintergrund." }),
        ),
        h("div", { class: "field" },
          h("label", { text: "Auto-Lock nach Inaktivität (Minuten, 0 = aus)" }),
          autoLock,
          h("p", { class: "hint", text: "Der Vault wird nach der angegebenen Zeit ohne Eingabe automatisch gesperrt und aus dem Speicher entfernt." }),
        ),
        h("div", { class: "field" },
          h("label", { text: "Farbschema" }),
          theme,
          h("p", { class: "hint", text: "Hell, Dunkel, System und Hoher Kontrast sind gerätelokale Einstellungen." }),
        ),
        error,
        h("div", { class: "modal-actions" }, submit),
      ),
    ),
  );
  screen.appendChild(
    h(
      "div",
      { class: "card" },
      h("h2", { text: "Lokales Gerät" }),
      h("dl", { class: "detail-grid" },
        h("dt", { text: "Vault-ID" }), h("dd", { class: "mono", text: status.vault_id || "-" }),
        h("dt", { text: "Geräte-ID" }), h("dd", { class: "mono", text: status.device_id || "-" }),
        h("dt", { text: "Epoche" }), h("dd", { text: String(status.epoch ?? "-") }),
        h("dt", { text: "Transport-Endpoint-ID" }), h("dd", { class: "mono", text: status.transport_endpoint_id }),
        h("dt", { text: "Vault-Datei" }), h("dd", { class: "mono", text: status.vault_path }),
        h("dt", { text: "Sync-Store" }), h("dd", { class: "mono", text: status.db_path }),
      ),
      h("p", { class: "hint", text: "Die Transport-Endpoint-ID bleibt über Neustarts stabil und kann für manuelle Peer-Einträge verwendet werden." }),
    ),
  );
}

// ---------------------------------------------------------------------------
// Modals / recovery code
// ---------------------------------------------------------------------------

function openModal(title, content) {
  closeModal();
  const backdrop = h("div", {
    class: "modal-backdrop",
    onClick: (event) => {
      if (event.target === backdrop) closeModal();
    },
  });
  backdrop.appendChild(
    h("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": title },
      h("h2", { text: title }),
      content,
    ),
  );
  $("modal-root").appendChild(backdrop);
}

function closeModal() {
  const root = $("modal-root");
  if (root) clear(root);
}

function openRecoveryModal(code) {
  const body = h(
    "div",
    null,
    h("p", { text: "Bewahre diesen Recovery-Code jetzt sicher und getrennt von der Passphrase auf. Er wird nur einmal angezeigt." }),
    h("div", { class: "recovery-code", text: code }),
    h("div", { class: "modal-actions" },
      h("button", { text: "Code kopieren", onClick: () => copyText(code, true) }),
      h("button", { class: "primary", text: "Ich habe den Code gespeichert", onClick: closeModal }),
    ),
    h("div", { class: "warning-box", text: "Ohne Passphrase, Recovery-Code oder Backup ist der Vault nicht wiederherstellbar. Es gibt kein Konto und keinen Passwort-Reset." }),
  );
  openModal("Recovery-Code", body);
}

// ---------------------------------------------------------------------------
// Event wiring / polling / boot
// ---------------------------------------------------------------------------

async function pollPairing() {
  if (!state.status || !state.status.unlocked || state.inviteBusy) return;
  await refreshPairingAndRender();
}

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeModal();
});

let lastActivitySent = 0;
function reportActivity() {
  if (!state.status || !state.status.unlocked) return;
  const now = Date.now();
  if (now - lastActivitySent < 15000) return;
  lastActivitySent = now;
  invoke("touch_activity").catch(() => {});
}
document.addEventListener("pointerdown", reportActivity, true);
document.addEventListener("keydown", reportActivity, true);

async function boot() {
  applyTheme(localStorage.getItem("safeky-theme") || "system");
  if (tauri && tauri.event && tauri.event.listen) {
    try {
      await tauri.event.listen("state-changed", async () => {
        try {
          state.status = await invoke("get_status");
          if (state.status.unlocked) await refreshData();
          const modalOpen = Boolean(document.querySelector(".modal-backdrop"));
          const typing = document.activeElement && ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName);
          if (!modalOpen && !typing) renderAll();
          else renderHeader();
        } catch {
          // ignore
        }
      });
      await tauri.event.listen("sync-finished", async (event) => {
        const payload = event.payload || {};
        if (payload.ok) {
          toast("Hintergrund-Sync abgeschlossen.");
        } else {
          const message = String(payload.error || "Unbekannter Fehler");
          if (message.includes("NEUE_EPOCHE:")) openEpochRotationModal(message);
          else toast(`Hintergrund-Sync fehlgeschlagen: ${message}`, true);
        }
        try {
          await refreshStatus({ render: false });
          const modalOpen = Boolean(document.querySelector(".modal-backdrop"));
          const typing = document.activeElement && ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName);
          if (!modalOpen && !typing) renderAll();
          else renderHeader();
        } catch {
          // ignore
        }
      });
    } catch {
      // events are optional fallback to polling/actions
    }
  }
  await refreshStatus();
  setInterval(pollPairing, 2000);
}

window.addEventListener("DOMContentLoaded", boot);
