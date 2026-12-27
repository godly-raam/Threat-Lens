importScripts("config.js", "policy.js", "inspection.js", "media-inspector.js");

const { apiBase } = globalThis.ThreatLensConfig;
const {
  MAX_UPLOAD_BYTES,
  SLICE_HEADER_BYTES,
  PDF_SCAN_LIMIT,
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
} = globalThis.ThreatLensInspection;

const verdictCache = new Map();
const approvedDownloadUrls = new Map();
const APPROVAL_TTL_MS = 2 * 60 * 1000;

function approveDownloadUrl(url) {
  if (!url || !/^https?:\/\//i.test(url)) return;
  approvedDownloadUrls.set(url, Date.now() + APPROVAL_TTL_MS);
}

function isDownloadUrlApproved(url) {
  if (!url) return false;
  const expiresAt = approvedDownloadUrls.get(url);
  if (!expiresAt || expiresAt <= Date.now()) {
    approvedDownloadUrls.delete(url);
    return false;
  }
  // A user approval is single-use and short-lived.
  approvedDownloadUrls.delete(url);
  return true;
}

function requiresReview(data) {
  return !globalThis.ThreatLensPolicy || !globalThis.ThreatLensPolicy.isAutoReleaseEligible(data);
}

async function sendBytesToNeuralBackend(uint8Array, filename, mimeType) {
  const uploadBytes = uint8Array.length > MAX_UPLOAD_BYTES
    ? uint8Array.subarray(0, SLICE_HEADER_BYTES)
    : uint8Array;

  const blob = new Blob([uploadBytes], { type: mimeType || "application/octet-stream" });
  const formData = new FormData();
  formData.append("file", blob, filename || "intercepted_target.bin");
  formData.append("analysis_mode", "auto");

  const response = await fetch(`${apiBase}/api/analyze`, {
    method: "POST",
    body: formData
  });

  if (!response.ok) {
    const errBody = await response.json().catch(() => ({}));
    throw new Error(errBody.detail || `Backend returned HTTP ${response.status}`);
  }
  return await response.json();
}

async function analyzeBufferWithBackend(uint8Array, filename, mimeType, originalSize = uint8Array.length) {
  const fileHash = await sha256Hex(uint8Array);
  if (verdictCache.has(fileHash)) {
    return verdictCache.get(fileHash);
  }

  const magic = detectMagic(uint8Array);
  let result;

  if (magic.kind === "pdf") {
    result = inspectPdfBuffer(uint8Array, filename);
    result.sha256 = fileHash;
    result.file_size = uint8Array.length;
  } else if (magic.kind === "executable") {
    result = await sendBytesToNeuralBackend(uint8Array, filename, mimeType);
  } else if (magic.kind === "media") {
    if (globalThis.ThreatLensMediaInspector) {
      result = await globalThis.ThreatLensMediaInspector.inspectRasterBytes(uint8Array, {
        filename,
        mimeType,
        detectedFormat: magic.format
      });
    }
    // Older workers without OffscreenCanvas fall back to the hosted API.
    if (!result) result = await sendBytesToNeuralBackend(uint8Array, filename, mimeType);
  } else {
    result = buildUnsupportedResult(filename, mimeType);
    result.sha256 = fileHash;
    result.file_size = uint8Array.length;
  }

  const isLocallyCompleteMedia = result.analysis_source === "local-browser" &&
    result.inspection_coverage && result.inspection_coverage.complete === true &&
    originalSize <= uint8Array.length;
  const isUnsupported = magic.kind === "unknown";
  const isPartialInspection = isUnsupported
    ? true
    : magic.kind === "pdf"
      ? originalSize > PDF_SCAN_LIMIT
      : (!isLocallyCompleteMedia && (originalSize > MAX_UPLOAD_BYTES || originalSize > uint8Array.length));
  const inspectedBytes = isLocallyCompleteMedia
    ? originalSize
    : isUnsupported
      ? Math.min(originalSize, 8)
      : magic.kind === "pdf"
        ? Math.min(originalSize, PDF_SCAN_LIMIT)
        : Math.min(originalSize, originalSize > MAX_UPLOAD_BYTES ? SLICE_HEADER_BYTES : uint8Array.length);
  result.inspection_coverage = {
    original_size_bytes: originalSize,
    inspected_bytes: inspectedBytes,
    complete: !isPartialInspection
  };
  if (isPartialInspection && String(result.risk_level || "").toUpperCase() === "LOW") {
    result.risk_level = "UNKNOWN";
    result.verdict = "UNKNOWN / PARTIAL CONTENT INSPECTION";
    result.automatic_release_eligible = false;
    result.triage_status = "REVIEW_REQUIRED";
    result.ai_analysis = result.ai_analysis || {};
    result.ai_analysis.executive_summary = (result.ai_analysis.executive_summary || "Inspection completed.") +
      " Only a bounded portion of this attachment was inspected; the full file is not verified.";
    result.ai_analysis.recommended_action = "HOLD: Do not release automatically. Re-scan the complete file through a supported full-content path.";
  }
  verdictCache.set(fileHash, result);
  return result;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const senderUrl = String((sender && sender.url) || "");

  if (message.type === "THREATLENS_ANALYZE_FILE") {
    if (!isAllowedSenderUrl(senderUrl)) {
      sendResponse({ error: "Unsupported message origin." });
      return false;
    }
    (async () => {
      try {
        const bytes = base64ToUint8Array(message.base64Data);
        const data = await analyzeBufferWithBackend(bytes, message.filename, message.mimeType, message.originalSize || bytes.length);
        sendResponse({ data });
      } catch (err) {
        sendResponse({ error: err.message });
      }
    })();
    return true;
  }

  if (message.type === "THREATLENS_USER_RELEASE_URL") {
    if (!isReleaseSenderUrl(senderUrl)) {
      sendResponse({ error: "Manual PDF release must be requested from the supported Gmail page." });
      return false;
    }
    if (!isSupportedAttachmentUrl(message.url)) {
      sendResponse({ error: "Only a held Gmail/Google attachment can be manually released." });
      return false;
    }
    approveDownloadUrl(message.url);
    chrome.downloads.download({
      url: message.url,
      filename: sanitizeDownloadFilename(message.filename),
      conflictAction: "uniquify",
      saveAs: true
    }, (downloadId) => {
      const error = chrome.runtime.lastError;
      if (error) sendResponse({ error: error.message });
      else sendResponse({ ok: true, downloadId });
    });
    return true;
  }

  if (message.type === "THREATLENS_ANALYZE_URL") {
    if (!isAllowedSenderUrl(senderUrl)) {
      sendResponse({ error: "Unsupported message origin." });
      return false;
    }
    (async () => {
      try {
        const res = await fetch(message.url, { credentials: "include" });
        if (!res.ok) throw new Error(`Attachment fetch returned HTTP ${res.status}`);
        const arrayBuffer = await res.arrayBuffer();
        const bytes = new Uint8Array(arrayBuffer);
        const contentType = res.headers.get("content-type") || "application/octet-stream";

        let resolvedFilename = message.filename;
        const disp = res.headers.get("content-disposition") || "";
        const fnameMatch = disp.match(/filename\*?=(?:UTF-8''|")?([^";\r\n]+)/i);
        if (fnameMatch && fnameMatch[1]) {
          try {
            resolvedFilename = decodeURIComponent(fnameMatch[1].replace(/"/g, "").trim());
          } catch (e) {
            resolvedFilename = fnameMatch[1].replace(/"/g, "").trim();
          }
        }

        const data = await analyzeBufferWithBackend(bytes, resolvedFilename, contentType);
        if (globalThis.ThreatLensPolicy && globalThis.ThreatLensPolicy.isAutoReleaseEligible(data)) {
          approveDownloadUrl(message.url);
          if (res.url) approveDownloadUrl(res.url);
        }

        const base64Data = bytes.length <= 25 * 1024 * 1024 ? uint8ArrayToBase64(bytes) : null;
        sendResponse({ data, base64Data, mimeType: contentType, resolvedFilename });
      } catch (err) {
        sendResponse({ error: err.message });
      }
    })();
    return true;
  }

  return false;
});

chrome.downloads.onDeterminingFilename.addListener((downloadItem) => {
  const url = downloadItem.url || "";
  const finalUrl = downloadItem.finalUrl || "";
  const ref = (downloadItem.referrer || "").toLowerCase();
  const fname = downloadItem.filename || "downloaded_attachment";

  if (url.startsWith("blob:") || finalUrl.startsWith("blob:")) {
    return;
  }

  const isGmailDownload =
    url.includes("mail.google.com") ||
    finalUrl.includes("mail.google.com") ||
    url.includes("googleusercontent.com") ||
    finalUrl.includes("googleusercontent.com") ||
    ref.includes("mail.google.com");

  if (!isGmailDownload) {
    return;
  }

  if (isDownloadUrlApproved(url) || isDownloadUrlApproved(finalUrl)) {
    return;
  }

  chrome.downloads.cancel(downloadItem.id, () => {
    chrome.downloads.removeFile(downloadItem.id, () => {
      void chrome.runtime.lastError;
    });
    chrome.downloads.erase({ id: downloadItem.id });
  });

  const targetUrl = finalUrl || url;

  chrome.tabs.query({ url: "https://mail.google.com/*" }, async (tabs) => {
    const activeTab = tabs && tabs[0];
    if (activeTab) {
      chrome.tabs.sendMessage(activeTab.id, {
        type: "THREATLENS_BG_SCAN_START",
        filename: fname,
        mimeType: downloadItem.mime || "",
        sizeBytes: downloadItem.totalBytes || 0
      });
    }

    try {
      const res = await fetch(targetUrl, { credentials: "include" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const buf = await res.arrayBuffer();
      const bytes = new Uint8Array(buf);
      const mimeType = res.headers.get("content-type") || downloadItem.mime || "application/octet-stream";

      const verdictData = await analyzeBufferWithBackend(bytes, fname, mimeType);
      if (!requiresReview(verdictData)) {
        approveDownloadUrl(url);
        approveDownloadUrl(finalUrl);
      }

      if (activeTab) {
        const base64Data = globalThis.ThreatLensPolicy && globalThis.ThreatLensPolicy.isAutoReleaseEligible(verdictData) && bytes.length <= 25 * 1024 * 1024
          ? uint8ArrayToBase64(bytes)
          : null;
        chrome.tabs.sendMessage(activeTab.id, {
          type: "THREATLENS_BG_SCAN_RESULT",
          filename: fname,
          data: verdictData,
          base64Data,
          mimeType,
          sourceUrl: targetUrl
        });
      }
    } catch (err) {
      if (activeTab) {
        chrome.tabs.sendMessage(activeTab.id, {
          type: "THREATLENS_BG_SCAN_ERROR",
          filename: fname,
          error: err.message
        });
      }
    }
  });
});
