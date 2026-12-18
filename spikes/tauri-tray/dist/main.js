"use strict";

const status = document.getElementById("status");
if (status) {
  status.textContent = `WebView bereit: ${navigator.userAgent}`;
}
