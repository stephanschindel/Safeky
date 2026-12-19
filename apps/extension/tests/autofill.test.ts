// SPDX-License-Identifier: GPL-3.0-or-later
import assert from "node:assert/strict";
import test from "node:test";
import { selectCredentialFields, type FieldDescriptor } from "../src/shared/autofill";

function field(index: number, overrides: Partial<FieldDescriptor> = {}): FieldDescriptor {
  return {
    index,
    type: "text",
    name: "",
    id: "",
    autocomplete: "",
    placeholder: "",
    visible: true,
    disabled: false,
    readOnly: false,
    formKey: "form-0",
    ...overrides,
  };
}

test("selects username and password in a login form", () => {
  const fields = [
    field(0, { name: "email", type: "email", autocomplete: "username" }),
    field(1, { type: "password", autocomplete: "current-password" }),
  ];
  assert.deepEqual(selectCredentialFields(fields), { username: 0, password: 1 });
});

test("skips hidden, disabled, read-only and invisible password fields", () => {
  const fields = [
    field(0, { type: "password", visible: false }),
    field(1, { type: "password", disabled: true }),
    field(2, { type: "password", readOnly: true }),
    field(3, { type: "password", autocomplete: "current-password" }),
  ];
  assert.deepEqual(selectCredentialFields(fields), { password: 3 });
});

test("returns empty when no visible password field exists", () => {
  assert.deepEqual(
    selectCredentialFields([field(0, { name: "username", autocomplete: "username" })]),
    {},
  );
});

test("selects OTP field by autocomplete or name and ignores hidden OTP", () => {
  const fields = [
    field(0, { name: "username", autocomplete: "username" }),
    field(1, { type: "password", autocomplete: "current-password" }),
    field(2, { name: "otp", autocomplete: "one-time-code", type: "tel" }),
    field(3, { name: "totp", visible: false }),
  ];
  assert.deepEqual(selectCredentialFields(fields), {
    username: 0,
    password: 1,
    otp: 2,
  });

  const byName = [
    field(0, { name: "login_user" }),
    field(1, { type: "password" }),
    field(2, { name: "two_factor_code" }),
  ];
  assert.equal(selectCredentialFields(byName).otp, 2);
});

test("does not treat a search box as username", () => {
  const fields = [
    field(0, { type: "search", name: "search", placeholder: "Suche" }),
    field(1, { type: "password" }),
  ];
  const selected = selectCredentialFields(fields);
  assert.equal(selected.password, 1);
  assert.equal(selected.username, undefined);
});

test("prefers username fields within the password form", () => {
  const fields = [
    field(0, { name: "username", autocomplete: "username", formKey: "form-other" }),
    field(1, { type: "password", formKey: "form-0" }),
  ];
  const selected = selectCredentialFields(fields);
  assert.equal(selected.password, 1);
  assert.equal(selected.username, undefined);
});

test("does not select checkbox or submit inputs as username or OTP", () => {
  const fields = [
    field(0, { type: "checkbox", name: "remember_username" }),
    field(1, { type: "password" }),
    field(2, { type: "submit", name: "one_time_code_submit" }),
  ];
  assert.deepEqual(selectCredentialFields(fields), { password: 1 });
});
