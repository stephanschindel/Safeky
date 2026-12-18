// SPDX-License-Identifier: GPL-3.0-or-later
// M0 spike: attach to chrome.webAuthenticationProxy and log WebAuthn requests.
// The spike intentionally declines every request so the browser falls back to
// its native passkey UI. No credentials are created or stored.

const api = globalThis.chrome?.webAuthenticationProxy;

async function attach() {
  if (!api) {
    console.error("[safeky-spike] chrome.webAuthenticationProxy is not available");
    return;
  }
  try {
    await api.attach();
    console.log("[safeky-spike] attached to webAuthenticationProxy");
  } catch (error) {
    console.error("[safeky-spike] attach failed:", error);
  }
}

function decline(requestId) {
  return {
    requestId,
    error: {
      name: "NotAllowedError",
      message: "Safeky spike declines this request so the browser can show its native fallback.",
    },
  };
}

if (api) {
  api.onCreateRequest.addListener(async (request) => {
    console.log("[safeky-spike] create request", request.requestId);
    try {
      await api.completeCreateRequest(decline(request.requestId));
    } catch (error) {
      console.error("[safeky-spike] completeCreateRequest failed:", error);
    }
  });

  api.onGetRequest.addListener(async (request) => {
    console.log("[safeky-spike] get request", request.requestId);
    try {
      await api.completeGetRequest(decline(request.requestId));
    } catch (error) {
      console.error("[safeky-spike] completeGetRequest failed:", error);
    }
  });

  if (api.onIsUvpaaRequest) {
    api.onIsUvpaaRequest.addListener(async (request) => {
      console.log("[safeky-spike] isUvpaa request", request.requestId);
      try {
        await api.completeIsUvpaaRequest({ requestId: request.requestId, isUvpaa: false });
      } catch (error) {
        console.error("[safeky-spike] completeIsUvpaaRequest failed:", error);
      }
    });
  }
}

chrome.runtime.onInstalled.addListener(() => {
  void attach();
});

chrome.runtime.onStartup.addListener(() => {
  void attach();
});
