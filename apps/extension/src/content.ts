// SPDX-License-Identifier: GPL-3.0-or-later
// Content script injected on demand via chrome.scripting.executeScript after a
// user-initiated fill action. It only reacts to extension runtime messages.

import { selectCredentialFields, type FieldDescriptor } from "./shared/autofill";
import type { FillMessage, FillResult, LoginCredentials } from "./shared/types";

const api: any = (globalThis as any).browser ?? (globalThis as any).chrome;
const LOADED_FLAG = "__safekyContentLoaded";

function isVisible(input: HTMLInputElement): boolean {
  if (!input.isConnected) return false;
  const style = window.getComputedStyle(input);
  if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
    return false;
  }
  const rect = input.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
}

function setNativeValue(input: HTMLInputElement, value: string): void {
  const descriptor = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(input), "value");
  if (descriptor?.set) {
    descriptor.set.call(input, value);
  } else {
    input.value = value;
  }
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

function descriptorFor(
  input: HTMLInputElement,
  index: number,
  formKey: string,
): FieldDescriptor {
  return {
    index,
    type: (input.getAttribute("type") ?? input.type ?? "text").toLowerCase(),
    name: input.name ?? "",
    id: input.id ?? "",
    autocomplete: input.getAttribute("autocomplete") ?? "",
    placeholder: input.getAttribute("placeholder") ?? "",
    visible: isVisible(input),
    disabled: input.disabled,
    readOnly: input.readOnly,
    formKey,
  };
}

function fillCredentials(credentials: LoginCredentials): FillResult {
  const inputs = Array.from(document.querySelectorAll<HTMLInputElement>("input"));
  const forms = Array.from(document.forms);
  const descriptors: FieldDescriptor[] = inputs.map((input, index) => {
    const formIndex = input.form ? forms.indexOf(input.form) : -1;
    return descriptorFor(input, index, formIndex >= 0 ? `form-${formIndex}` : "");
  });

  const selected = selectCredentialFields(descriptors);
  if (selected.password === undefined) {
    return { filled: false, reason: "no-password-field" };
  }

  let usernameFilled = false;
  let passwordFilled = false;
  let totpFilled = false;

  if (selected.username !== undefined && credentials.username.length > 0) {
    const input = inputs[selected.username];
    if (input) {
      setNativeValue(input, credentials.username);
      usernameFilled = true;
    }
  }
  if (credentials.password.length > 0) {
    const input = inputs[selected.password];
    if (input) {
      setNativeValue(input, credentials.password);
      passwordFilled = true;
    }
  }
  const totpCode = credentials.totp?.code ?? "";
  if (selected.otp !== undefined && totpCode.length > 0) {
    const input = inputs[selected.otp];
    if (input) {
      setNativeValue(input, totpCode);
      totpFilled = true;
    }
  }

  return {
    filled: usernameFilled || passwordFilled || totpFilled,
    usernameFilled,
    passwordFilled,
    totpFilled,
    reason: usernameFilled || passwordFilled || totpFilled ? undefined : "empty-credentials",
  };
}

function captureSubmission(form: HTMLFormElement): void {
  const inputs = Array.from(form.querySelectorAll<HTMLInputElement>("input"));
  const descriptors = inputs.map((input, index) =>
    descriptorFor(input, index, "submitted-form"),
  );
  const selected = selectCredentialFields(descriptors);
  if (selected.password === undefined) return;
  const password = inputs[selected.password]?.value ?? "";
  if (password.length === 0) return;
  const username =
    selected.username !== undefined ? (inputs[selected.username]?.value ?? "") : "";
  void api.runtime
    .sendMessage({ type: "safeky:candidate", username, password })
    .catch(() => undefined);
}

if (!(globalThis as any)[LOADED_FLAG]) {
  (globalThis as any)[LOADED_FLAG] = true;
  api.runtime.onMessage.addListener(
    (message: FillMessage, _sender: unknown, sendResponse: (result: FillResult) => void) => {
      if (message?.type !== "safeky:fill") return false;
      try {
        sendResponse(fillCredentials(message.credentials));
      } catch {
        sendResponse({ filled: false, reason: "fill-error" });
      }
      return true;
    },
  );
  document.addEventListener(
    "submit",
    (event) => {
      const target = event.target;
      if (target instanceof HTMLFormElement) {
        captureSubmission(target);
      }
    },
    true,
  );
}
