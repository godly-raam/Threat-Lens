(function (root) {
  "use strict";

  const MAX_UPLOAD_BYTES = 4 * 1024 * 1024;
  const SLICE_HEADER_BYTES = 256 * 1024;
  const PDF_SCAN_LIMIT = 2 * 1024 * 1024;
  const PDF_TOKENS = ["/Launch", "/JavaScript", "/JS", "/RichMedia", "/EmbeddedFile", "/SubmitForm", "/GoToR"];
  const PDF_AUTO_ACTIONS = ["/OpenAction", "/AA"];
  const UNSUPPORTED_EXTENSIONS = ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "js", "ps1", "bat", "zip", "rar", "7z"];

  function hasMagicBytes(bytes, sig, offset = 0) {
    if (!bytes || bytes.length < offset + sig.length) return false;
    for (let i = 0; i < sig.length; i++) {
      if (bytes[offset + i] !== sig[i]) return false;
    }
    return true;
  }

  function detectMagic(bytes) {
    if (hasMagicBytes(bytes, [0x25, 0x50, 0x44, 0x46, 0x2D])) {
      return { kind: "pdf", format: "PDF Document" };
    }
    if (hasMagicBytes(bytes, [0x4D, 0x5A])) {
      return { kind: "executable", format: "PE / Windows Executable" };
    }
    if (hasMagicBytes(bytes, [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])) {
      return { kind: "media", format: "PNG Image" };
    }
    if (hasMagicBytes(bytes, [0xFF, 0xD8, 0xFF])) {
      return { kind: "media", format: "JPEG Image" };
    }
    if (hasMagicBytes(bytes, [0x47, 0x49, 0x46, 0x38])) {
      return { kind: "media", format: "GIF Image" };
    }
    if (hasMagicBytes(bytes, [0x42, 0x4D])) {
      return { kind: "media", format: "BMP Image" };
    }
    if (hasMagicBytes(bytes, [0x52, 0x49, 0x46, 0x46]) &&
        hasMagicBytes(bytes, [0x57, 0x45, 0x42, 0x50], 8)) {
      return { kind: "media", format: "WebP Image" };
    }
    return { kind: "unknown", format: "Unknown / Unsupported Format" };
  }

  function sanitizeDownloadFilename(filename) {
    const safe = String(filename || "unverified.pdf").split(/[\\/]/).pop()
      .replace(/[<>:"|?*\x00-\x1F]/g, "_").slice(0, 180);
    return safe || "unverified.pdf";
  }

  function _hostname(rawUrl) {
    try {
      return new URL(rawUrl).hostname;
    } catch (error) {
      return "";
    }
  }

  function isSupportedAttachmentUrl(rawUrl) {
    try {
      const url = new URL(rawUrl);
      return url.protocol === "https:" &&
        (url.hostname === "mail.google.com" || url.hostname === "googleusercontent.com" ||
          url.hostname.endsWith(".googleusercontent.com"));
    } catch (error) {
      return false;
    }
  }

  function isAllowedSenderUrl(rawUrl) {
    const host = _hostname(rawUrl);
    return host === "mail.google.com" || host === "web.whatsapp.com";
  }

  function isReleaseSenderUrl(rawUrl) {
    return _hostname(rawUrl) === "mail.google.com";
  }

  function base64ToUint8Array(base64) {
    const binaryString = atob(base64);
    const bytes = new Uint8Array(binaryString.length);
    for (let i = 0; i < binaryString.length; i++) {
      bytes[i] = binaryString.charCodeAt(i);
    }
    return bytes;
  }

  function uint8ArrayToBase64(uint8Array) {
    let binary = "";
    const chunkSize = 0x8000;
    for (let i = 0; i < uint8Array.length; i += chunkSize) {
      binary += String.fromCharCode.apply(null, uint8Array.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  async function sha256Hex(uint8Array) {
    const hashBuffer = await crypto.subtle.digest("SHA-256", uint8Array);
    return Array.from(new Uint8Array(hashBuffer))
      .map(b => b.toString(16).padStart(2, "0"))
      .join("");
  }

  function inspectPdfBuffer(uint8Array, filename) {
    const scanLen = Math.min(uint8Array.length, PDF_SCAN_LIMIT);
    let rawText = "";
    const chunk = 0x8000;
    for (let i = 0; i < scanLen; i += chunk) {
      rawText += String.fromCharCode.apply(null, uint8Array.subarray(i, Math.min(i + chunk, scanLen)));
    }

    let embeddedExe = false;
    const peMarkerIdx = rawText.indexOf("This program cannot be run");
    if (peMarkerIdx !== -1) {
      const mzSearchStart = Math.max(0, peMarkerIdx - 512);
      const mzIdx = rawText.lastIndexOf("MZ", peMarkerIdx);
      embeddedExe = mzIdx >= mzSearchStart;
    }

    const found = PDF_TOKENS.filter(token => rawText.includes(token));
    const foundAuto = PDF_AUTO_ACTIONS.filter(token => rawText.includes(token));
    const pageMatches = rawText.match(/\/Type\s*\/Page\b/g);
    const pageCount = pageMatches ? pageMatches.length : 1;
    const severe = embeddedExe || found.includes("/Launch") ||
      (foundAuto.length > 0 && (found.includes("/JavaScript") || found.includes("/JS") || found.includes("/EmbeddedFile")));

    let risk = "UNKNOWN";
    let verdict = "NO SELECTED PDF TOKENS FOUND — REVIEW REQUIRED";
    let summary = "No selected indicators were found in the visible PDF bytes. Compressed or obfuscated object streams are not decoded, so this document remains unverified.";
    let action = "HOLD: Complete full-object PDF analysis or independent review before release.";
    if (severe) {
      risk = "CRITICAL";
      verdict = "HIGH-RISK PDF STRUCTURAL INDICATORS";
      summary = "The PDF contains a high-risk combination of selected active-content indicators. This is a structural signal, not proof that an exploit executed.";
      action = "HOLD: Do not open; escalate for full PDF object analysis in an isolated workflow.";
    } else if (found.length > 0 || foundAuto.length > 0) {
      risk = "MEDIUM";
      verdict = "PDF STRUCTURAL INDICATORS — REVIEW";
      summary = "The PDF contains selected structural indicators: " + found.concat(foundAuto).join(", ") + ".";
      action = "HOLD: Verify sender and inspect the document with a full-object PDF parser.";
    }

    return {
      filename,
      detected_format: "PDF Document",
      extension_spoofed: false,
      threat_vector: "Vector C (PDF Structural Inspection)",
      verdict,
      risk_level: risk,
      confidence: null,
      automatic_release_eligible: false,
      triage_status: "REVIEW_REQUIRED",
      inspection_coverage: {
        original_size_bytes: uint8Array.length,
        inspected_bytes: scanLen,
        complete: uint8Array.length <= PDF_SCAN_LIMIT,
        method: "bounded visible-byte token scan"
      },
      document_metrics: {
        page_count_estimate: pageCount,
        indicators: found.concat(foundAuto),
        embedded_executable_marker: embeddedExe,
        full_object_scan: false,
        inspection_scope: "Visible PDF bytes only; compressed/obfuscated object streams are not decoded."
      },
      ai_analysis: { executive_summary: summary, recommended_action: action, threat_severity: risk }
    };
  }

  function buildUnsupportedResult(filename, mimeType) {
    const fileExt = String(filename || "").toLowerCase().split(".").pop();
    return {
      filename,
      detected_format: mimeType || "Unknown / Unsupported Format",
      extension_spoofed: false,
      unsupported_format: true,
      unsupported_extension: UNSUPPORTED_EXTENSIONS.includes(fileExt),
      threat_vector: "Magic-Byte Header Verification",
      verdict: "SUSPICIOUS / UNSUPPORTED FORMAT",
      risk_level: "MEDIUM",
      confidence: null,
      automatic_release_eligible: false,
      triage_status: "REVIEW_REQUIRED",
      ai_analysis: {
        executive_summary: "The attachment format is not supported by the current inspection engines. It is not marked clean.",
        recommended_action: "Hold the attachment. Add a dedicated parser or inspect it in an isolated environment before release.",
        threat_severity: "MEDIUM"
      }
    };
  }

  const api = Object.freeze({
    MAX_UPLOAD_BYTES,
    SLICE_HEADER_BYTES,
    PDF_SCAN_LIMIT,
    PDF_TOKENS,
    PDF_AUTO_ACTIONS,
    UNSUPPORTED_EXTENSIONS,
    hasMagicBytes,
    detectMagic,
    sanitizeDownloadFilename,
    isSupportedAttachmentUrl,
    isAllowedSenderUrl,
    isReleaseSenderUrl,
    base64ToUint8Array,
    uint8ArrayToBase64,
    sha256Hex,
    inspectPdfBuffer,
    buildUnsupportedResult
  });
  root.ThreatLensInspection = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
