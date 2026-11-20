/* Passkey (WebAuthn) browser side. Loaded from our own origin so the strict CSP (script-src 'self')
   allows it. Never uses innerHTML: server messages are written with textContent only. */
(function () {
  "use strict";
  var root = document.getElementById("passkey-root");
  if (!root) { return; }

  var mode = root.dataset.mode;
  var button = document.getElementById("passkey-button");
  var status = document.getElementById("passkey-status");

  function show(message, isError) {
    status.textContent = message;
    status.className = "flash " + (isError ? "error" : "info");
  }

  if (!window.PublicKeyCredential || !navigator.credentials) {
    show("This browser does not support passkeys. Try a current version of Chrome, Edge, Safari or Firefox.", true);
    button.disabled = true;
    return;
  }

  function b64uToBuffer(value) {
    var s = value.replace(/-/g, "+").replace(/_/g, "/");
    s += "=".repeat((4 - (s.length % 4)) % 4);
    var bin = atob(s);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { bytes[i] = bin.charCodeAt(i); }
    return bytes.buffer;
  }

  function bufferToB64u(buffer) {
    var bytes = new Uint8Array(buffer);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) { bin += String.fromCharCode(bytes[i]); }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function csrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  function post(url, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Requested-With": "fetch", "X-CSRF-Token": csrfToken() },
      body: JSON.stringify(body || {})
    }).then(function (response) {
      return response.json().catch(function () { return {}; }).then(function (data) {
        if (!response.ok) { throw new Error(data.error || "Request failed."); }
        return data;
      });
    });
  }

  function register() {
    return post(root.dataset.optionsUrl).then(function (options) {
      options.challenge = b64uToBuffer(options.challenge);
      options.user.id = b64uToBuffer(options.user.id);
      (options.excludeCredentials || []).forEach(function (c) { c.id = b64uToBuffer(c.id); });
      return navigator.credentials.create({ publicKey: options });
    }).then(function (cred) {
      return post(root.dataset.verifyUrl, {
        id: cred.id,
        rawId: bufferToB64u(cred.rawId),
        type: cred.type,
        response: {
          clientDataJSON: bufferToB64u(cred.response.clientDataJSON),
          attestationObject: bufferToB64u(cred.response.attestationObject),
          transports: cred.response.getTransports ? cred.response.getTransports() : []
        },
        clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}
      });
    });
  }

  function authenticate() {
    return post(root.dataset.optionsUrl).then(function (options) {
      options.challenge = b64uToBuffer(options.challenge);
      (options.allowCredentials || []).forEach(function (c) { c.id = b64uToBuffer(c.id); });
      return navigator.credentials.get({ publicKey: options });
    }).then(function (cred) {
      var r = cred.response;
      return post(root.dataset.verifyUrl, {
        id: cred.id,
        rawId: bufferToB64u(cred.rawId),
        type: cred.type,
        response: {
          clientDataJSON: bufferToB64u(r.clientDataJSON),
          authenticatorData: bufferToB64u(r.authenticatorData),
          signature: bufferToB64u(r.signature),
          userHandle: r.userHandle ? bufferToB64u(r.userHandle) : null
        },
        clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}
      });
    });
  }

  button.addEventListener("click", function () {
    button.disabled = true;
    show(mode === "register" ? "Follow your device's prompt to create a passkey..." :
                               "Follow your device's prompt to use your passkey...", false);
    (mode === "register" ? register() : authenticate()).then(function (data) {
      show("Success. Redirecting...", false);
      window.location.assign(data.next);
    }).catch(function (err) {
      show(err && err.message ? err.message : "That did not work. Please try again.", true);
      button.disabled = false;
    });
  });
}());
