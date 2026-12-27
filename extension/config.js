(function (root) {
  "use strict";

  const manifest =
    typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.getManifest
      ? chrome.runtime.getManifest()
      : null;

  root.ThreatLensConfig = Object.freeze({
    apiBase: "https://teem5002-aegissoc-backend.hf.space",
    consoleUrl: "https://aegis-soc-security.vercel.app",
    version: manifest && manifest.version ? manifest.version : "2.9.0"
  });
})(typeof globalThis !== "undefined" ? globalThis : this);
