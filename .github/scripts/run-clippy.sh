#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs clippy and emits compiler diagnostics as GitHub annotations on failure.
set +e
cargo clippy --all-targets --message-format=json -- -D warnings > clippy.json 2> clippy.err
status=$?
if [ "$status" -ne 0 ]; then
  python3 - <<'PY'
import json

emitted = 0
try:
    with open("clippy.json", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if obj.get("reason") != "compiler-message":
                continue
            msg = obj.get("message") or {}
            if msg.get("level") not in ("error", "warning"):
                continue
            text = (msg.get("message") or "").splitlines()[0][:500]
            code = (msg.get("code") or {}).get("code") or ""
            spans = msg.get("spans") or [{}]
            sp = next((s for s in spans if s.get("is_primary")), spans[0]) if spans else {}
            file_name = sp.get("file_name", "")
            line_no = sp.get("line_start", 1)
            col_no = sp.get("column_start", 1)
            title = f"Clippy {code}".strip()
            safe = text.replace("%", "%25").replace("\r", "").replace("\n", "%0A")
            print(f"::error file={file_name},line={line_no},col={col_no},title={title}::{safe}")
            emitted += 1
            if emitted >= 20:
                break
except FileNotFoundError:
    pass

if emitted == 0:
    try:
        with open("clippy.err", encoding="utf-8", errors="replace") as handle:
            tail = handle.read().splitlines()[-20:]
    except FileNotFoundError:
        tail = []
    safe = "%0A".join(line.replace("%", "%25").replace("\r", "") for line in tail)
    print(f"::error::{safe}")
PY
fi
exit "$status"
