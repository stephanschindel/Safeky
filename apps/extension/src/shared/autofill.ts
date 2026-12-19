// SPDX-License-Identifier: GPL-3.0-or-later
// Pure field-selection heuristics for autofill. Keeping this logic free of DOM
// types makes the security-relevant field targeting testable under Node.

export interface FieldDescriptor {
  index: number;
  type: string;
  name: string;
  id: string;
  autocomplete: string;
  placeholder: string;
  visible: boolean;
  disabled: boolean;
  readOnly: boolean;
  formKey: string;
}

export interface SelectedFields {
  username?: number;
  password?: number;
  otp?: number;
}

function tokenizeAutocomplete(value: string): string[] {
  return value.toLowerCase().split(/\s+/).filter(Boolean);
}

function isUsernameAutocomplete(field: FieldDescriptor): boolean {
  return tokenizeAutocomplete(field.autocomplete).some((token) =>
    ["username", "email", "tel", "name"].includes(token),
  );
}

function isOtpAutocomplete(field: FieldDescriptor): boolean {
  return tokenizeAutocomplete(field.autocomplete).includes("one-time-code");
}

function haystack(field: FieldDescriptor): string {
  return `${field.name} ${field.id} ${field.placeholder}`.toLowerCase();
}

function usernameScore(field: FieldDescriptor): number {
  let score = 0;
  if (isUsernameAutocomplete(field)) score += 100;
  if (field.type === "email") score += 40;
  if (field.type === "text" || field.type === "tel" || field.type === "") score += 5;
  const text = haystack(field);
  if (/(user|login|account|email)/.test(text)) score += 30;
  if (/(search|query|captcha|newsletter|comment)/.test(text)) score -= 50;
  return score;
}

function isTextLike(field: FieldDescriptor): boolean {
  return ["", "text", "email", "tel", "number", "search"].includes(field.type);
}

function otpScore(field: FieldDescriptor): number {
  if (!isTextLike(field)) return -1;
  let score = 0;
  if (isOtpAutocomplete(field)) score += 100;
  const text = haystack(field);
  if (/(otp|totp|2fa|mfa|one[-_ ]?time|auth[-_ ]?code|verification)/.test(text)) score += 40;
  if (field.type === "tel" || field.type === "text" || field.type === "") score += 5;
  if (field.type === "password" || field.type === "email" || field.type === "hidden") score -= 100;
  return score;
}

/**
 * Select username, password and OTP fields from visible, editable inputs.
 * Returns descriptor indices (not array positions). Never selects hidden,
 * disabled or read-only inputs and prefers fields inside the same form as the
 * first visible password input.
 */
export function selectCredentialFields(fields: FieldDescriptor[]): SelectedFields {
  const eligible = fields.filter(
    (field) => field.visible && !field.disabled && !field.readOnly && field.type !== "hidden",
  );
  const passwordCandidate = eligible.find((field) => field.type === "password");
  if (!passwordCandidate) {
    return {};
  }

  const selected: SelectedFields = { password: passwordCandidate.index };
  const sameForm = (field: FieldDescriptor): boolean =>
    passwordCandidate.formKey !== "" && field.formKey === passwordCandidate.formKey;
  const scope = eligible.filter(
    (field) =>
      field.index !== passwordCandidate.index &&
      (passwordCandidate.formKey === "" || sameForm(field)),
  );

  const usernameCandidates = scope
    .filter((field) => isTextLike(field) && field.type !== "password" && usernameScore(field) > 0)
    .sort((a, b) => {
      const scoreDiff = usernameScore(b) - usernameScore(a);
      if (scoreDiff !== 0) return scoreDiff;
      const aBefore = a.index < passwordCandidate.index ? 0 : 1;
      const bBefore = b.index < passwordCandidate.index ? 0 : 1;
      if (aBefore !== bBefore) return aBefore - bBefore;
      return Math.abs(a.index - passwordCandidate.index) - Math.abs(b.index - passwordCandidate.index);
    });
  if (usernameCandidates[0]) {
    selected.username = usernameCandidates[0].index;
  }

  const otpCandidates = scope
    .filter((field) => otpScore(field) > 0 && field.index !== selected.username)
    .sort((a, b) => {
      const scoreDiff = otpScore(b) - otpScore(a);
      if (scoreDiff !== 0) return scoreDiff;
      return a.index - b.index;
    });
  if (otpCandidates[0]) {
    selected.otp = otpCandidates[0].index;
  }
  return selected;
}
