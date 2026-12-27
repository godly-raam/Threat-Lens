(function () {
  const CONFIG = globalThis.ThreatLensConfig;
  const CONSOLE_URL = CONFIG.consoleUrl;
  const EXTENSION_VERSION = CONFIG.version;
  const POLICY = globalThis.ThreatLensPolicy;

  if (location.hostname === new URL(CONSOLE_URL).hostname) {
    document.documentElement.dataset.threatlensInstalled = EXTENSION_VERSION;
    window.dispatchEvent(new CustomEvent("THREATLENS_EXTENSION_READY", { detail: { version: EXTENSION_VERSION } }));
    return;
  }

  const sessionAttachmentCache = new Map();
  let lastPreviewedAttachment = null;

  function normalizeAttachmentKey(rawUrl, filename = "") {
    try {
      const u = new URL(rawUrl, location.origin);
      const attid = u.searchParams.get("attid") || "";
      const permmsgid = u.searchParams.get("permmsgid") || u.searchParams.get("th") || "";
      const realattid = u.searchParams.get("realattid") || "";
      if (permmsgid || attid || realattid) {
        return `gmail:${permmsgid}:${attid}:${realattid}:${filename.toLowerCase()}`;
      }
      u.searchParams.delete("disp");
      u.searchParams.delete("zw");
      u.searchParams.delete("s");
      return `url:${u.toString()}`;
    } catch (e) {
      return `raw:${rawUrl}:${filename}`;
    }
  }

  const hostEl = document.createElement("div");
  hostEl.id = "threatlens-shadow-host";
  hostEl.style.cssText = "all: initial; position: fixed; z-index: 2147483647; bottom: 20px; right: 20px; font-family: Inter, system-ui, sans-serif;";
  document.documentElement.appendChild(hostEl);

  const shadow = hostEl.attachShadow({ mode: "closed" });

  shadow.innerHTML = `
    <style>
      * { box-sizing: border-box; font-family: 'Inter', -apple-system, BlinkMacSystemFont, monospace, sans-serif; }
      .tl-pill {
        display: flex; align-items: center; gap: 8px;
        background: rgba(6, 11, 24, 0.94); color: #f1f5f9;
        border: 1px solid rgba(56, 189, 248, 0.45);
        padding: 8px 14px; border-radius: 999px;
        font-size: 12px; font-weight: 600; cursor: pointer;
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.65), 0 0 15px rgba(56, 189, 248, 0.2);
        backdrop-filter: blur(12px); transition: all 0.25s ease;
      }
      .tl-pill:hover { border-color: #38bdf8; transform: translateY(-2px); }
      .pulse-dot {
        width: 8px; height: 8px; border-radius: 50%;
        background: #10b981; box-shadow: 0 0 8px #10b981;
      }
      .tl-card {
        display: none; width: 375px;
        background: rgba(10, 16, 31, 0.97); color: #f1f5f9;
        border: 1px solid rgba(56, 189, 248, 0.4);
        border-radius: 16px; padding: 16px; margin-bottom: 10px;
        box-shadow: 0 20px 50px rgba(0, 0, 0, 0.85), 0 0 25px rgba(56, 189, 248, 0.15);
        backdrop-filter: blur(16px);
      }
      .tl-card.active { display: block; }
      .tl-card.threat { border-color: rgba(244, 63, 94, 0.85); box-shadow: 0 20px 50px rgba(0,0,0,0.9), 0 0 30px rgba(244, 63, 94, 0.35); }
      .tl-card.review { border-color: rgba(245, 158, 11, 0.85); box-shadow: 0 20px 50px rgba(0,0,0,0.9), 0 0 28px rgba(245, 158, 11, 0.28); }
      .tl-card.clean { border-color: rgba(16, 185, 129, 0.75); }
      .card-header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid rgba(51, 65, 85, 0.6); padding-bottom: 10px; margin-bottom: 12px; }
      .card-title { font-size: 13px; font-weight: 700; color: #ffffff; display: flex; align-items: center; gap: 6px; }
      .close-btn { background: none; border: none; color: #94a3b8; cursor: pointer; font-size: 15px; font-weight: bold; }
      .close-btn:hover { color: #ffffff; }
      .meta-row { font-size: 11px; color: #94a3b8; margin-bottom: 6px; word-break: break-all; font-family: monospace; }
      .verdict-banner {
        padding: 10px 12px; border-radius: 10px; font-size: 12px; font-weight: 700;
        margin: 10px 0; display: flex; justify-content: space-between; align-items: center;
      }
      .verdict-scanning { background: rgba(56, 189, 248, 0.12); color: #38bdf8; border: 1px solid rgba(56, 189, 248, 0.3); }
      .verdict-threat { background: rgba(244, 63, 94, 0.18); color: #fb7185; border: 1px solid rgba(244, 63, 94, 0.45); }
      .verdict-review { background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.42); }
      .verdict-clean { background: rgba(16, 185, 129, 0.16); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.4); }
      .summary-box { font-size: 11.5px; line-height: 1.45; color: #cbd5e1; background: rgba(2, 6, 23, 0.65); padding: 10px; border-radius: 8px; border: 1px solid rgba(30, 41, 59, 0.8); margin-bottom: 10px; }
      .btn-row { display: flex; gap: 8px; margin-top: 10px; }
      .btn {
        flex: 1; padding: 8px 10px; border-radius: 8px; font-size: 11px; font-weight: 600;
        text-align: center; cursor: pointer; border: none; text-decoration: none;
        transition: opacity 0.2s;
      }
      .btn:hover { opacity: 0.9; }
      .btn-primary { background: #38bdf8; color: #030712; }
      .btn-warning { background: rgba(245, 158, 11, 0.18); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.45); }
      .btn-warning[hidden] { display: none; }
      .drop-test-zone {
        margin-top: 8px; padding: 10px; border: 1px dashed rgba(56, 189, 248, 0.4);
        border-radius: 8px; text-align: center; font-size: 11px; color: #94a3b8; cursor: pointer;
      }
      .drop-test-zone:hover { border-color: #38bdf8; color: #e2e8f0; background: rgba(56, 189, 248, 0.05); }
    </style>

    <div class="tl-card" id="tlCard">
      <div class="card-header">
        <div class="card-title">🛡️ Threat Lens Edge Interceptor v${EXTENSION_VERSION}</div>
        <button class="close-btn" id="closeCardBtn">✕</button>
      </div>
      <div class="meta-row" id="fileMetaRow">Monitoring WhatsApp Web & Gmail attachments...</div>
      <div class="verdict-banner verdict-scanning" id="verdictBanner">
        <span id="verdictText">STANDBY // ATTACHMENT INSPECTION</span>
        <span id="confidenceText">PE • PDF • Media</span>
      </div>
      <div class="summary-box" id="summaryBox">
        Supported attachments are inspected and may be held for review. PDF token scans, PE-family scores, partial files and unsupported formats are not treated as verified clean.
      </div>
      <input type="file" id="manualFileInput" style="display:none" />
      <div class="drop-test-zone" id="manualScanTrigger">
        ⚡ Click Here to Test Manual File Triage
      </div>
      <div class="btn-row">
        <button class="btn btn-warning" id="downloadUnverifiedBtn" type="button" hidden>Download PDF anyway (unverified)</button>
        <button class="btn btn-warning" id="downloadUnverifiedImageBtn" type="button" hidden>Download image anyway (unverified)</button>
      </div>
      <div class="btn-row">
        <a class="btn btn-primary" href="${CONSOLE_URL}" target="_blank" rel="noopener noreferrer">Open Analyst Console</a>
      </div>
    </div>

    <div class="tl-pill" id="tlPill">
      <span class="pulse-dot" id="pillDot"></span>
      <span id="pillLabel">Threat Lens Inspection Ready</span>
    </div>
  `;

  const cardEl = shadow.getElementById("tlCard");
  const pillEl = shadow.getElementById("tlPill");
  const pillDot = shadow.getElementById("pillDot");
  const pillLabel = shadow.getElementById("pillLabel");
  const closeCardBtn = shadow.getElementById("closeCardBtn");
  const fileMetaRow = shadow.getElementById("fileMetaRow");
  const verdictBanner = shadow.getElementById("verdictBanner");
  const verdictText = shadow.getElementById("verdictText");
  const confidenceText = shadow.getElementById("confidenceText");
  const summaryBox = shadow.getElementById("summaryBox");
  const manualScanTrigger = shadow.getElementById("manualScanTrigger");
  const manualFileInput = shadow.getElementById("manualFileInput");
  const downloadUnverifiedBtn = shadow.getElementById("downloadUnverifiedBtn");
  const downloadUnverifiedImageBtn = shadow.getElementById("downloadUnverifiedImageBtn");
  let pendingPdfOverride = null;
  let pendingImageOverride = null;

  pillEl.addEventListener("click", () => cardEl.classList.toggle("active"));
  closeCardBtn.addEventListener("click", () => cardEl.classList.remove("active"));
  manualScanTrigger.addEventListener("click", () => manualFileInput.click());

  manualFileInput.addEventListener("change", (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onloadend = () => {
      const res = String(reader.result || "");
      const base64Data = res.includes(",") ? res.split(",")[1] : res;
      processInterceptedPayload({
        blobUrl: null,
        filename: file.name,
        mimeType: file.type || "application/octet-stream",
        originalSize: file.size,
        magicHex: "MANUAL_INSPECTION",
        base64Data: base64Data
      });
    };
    reader.readAsDataURL(file);
  });

  function showScanningUI(filename, sizeBytes, magicHex, actionLabel = "Hold Gate") {
    pendingPdfOverride = null;
    pendingImageOverride = null;
    downloadUnverifiedBtn.hidden = true;
    downloadUnverifiedImageBtn.hidden = true;
    cardEl.className = "tl-card active";
    pillDot.style.background = "#38bdf8";
    pillLabel.textContent = `Scanning: ${filename}`;
    const kb = sizeBytes ? (sizeBytes / 1024).toFixed(1) + " KB" : "Attachment Stream";
    fileMetaRow.textContent = `Target: ${filename} (${kb}) • Source: [${magicHex || "AUTO"}]`;
    verdictBanner.className = "verdict-banner verdict-scanning";
    const lowerName = String(filename || "").toLowerCase();
    const isPdf = lowerName.endsWith(".pdf");
    const isImage = /\.(png|jpe?g|gif|bmp|webp|tiff?)$/.test(lowerName);
    const isExecutable = /\.(exe|dll|sys|scr|com|ocx|cpl)$/.test(lowerName);
    if (isPdf) {
      verdictText.textContent = "PDF STRUCTURAL SCREEN";
      summaryBox.textContent = "Checking visible PDF tokens only. Compressed or obfuscated PDF objects are not fully parsed; results may require review.";
    } else if (isImage) {
      verdictText.textContent = "LOCAL IMAGE HEURISTIC SCAN";
      summaryBox.textContent = "Inspecting the image in this browser: pixel entropy and a bounded red-channel LSB sample. Raster images do not use ResNet and are not uploaded to the analysis API when local inspection is available.";
    } else if (isExecutable) {
      verdictText.textContent = "PE FAMILY MODEL TRIAGE";
      summaryBox.textContent = "Preparing a bounded PE byte projection for ResNet-50 family triage and Grad-CAM attribution. The model score is not a calibrated malware probability.";
    } else {
      verdictText.textContent = "FILE TYPE INSPECTION";
      summaryBox.textContent = "Checking file signature and supported inspection coverage. Unsupported and incomplete files remain held for review.";
    }
    confidenceText.textContent = actionLabel;
  }

  function isThreatVerdict(data) {
    return !POLICY || !POLICY.isAutoReleaseEligible(data);
  }

  function safeDownloadName(name) {
    return String(name || "downloaded_attachment").split(/[\\/]/).pop()
      .replace(/[<>:"|?*\\x00-\\x1F]/g, "_").slice(0, 180) || "downloaded_attachment";
  }

  function downloadBase64File(base64Data, mimeType, filename) {
    if (!base64Data) return false;
    try {
      const binary = atob(base64Data);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      const blob = new Blob([bytes], { type: mimeType || "application/octet-stream" });
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = safeDownloadName(filename);
      anchor.style.display = "none";
      document.documentElement.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(objectUrl), 5000);
      return true;
    } catch (error) {
      return false;
    }
  }

  function renderVerdictUI(filename, data, options = {}) {
    const {
      blobUrl,
      gmailUrl,
      base64Data,
      mimeType,
      triggerDownload = true,
      actionContext = "Download",
      fromCache = false,
      sourceUrl = null
    } = options;

    const verdict = String(data.verdict || "UNKNOWN").toUpperCase();
    const risk = String(data.risk_level || "UNKNOWN").toUpperCase();
    const isThreat = isThreatVerdict(data);
    const isPdf = String(data.threat_vector || "").toLowerCase().includes("pdf") ||
      String(data.detected_format || "").toLowerCase().includes("pdf");
    const isCritical = risk === "HIGH" || risk === "CRITICAL";
    const conf = data.confidence !== null && data.confidence !== undefined && Number.isFinite(Number(data.confidence)) ? Math.round(Number(data.confidence)) : null;
    const ai = data.ai_analysis || {};
    const containsEmbeddedExecutable = data.document_metrics?.embedded_executable_marker === true ||
      String(data.threat_vector || "").toLowerCase().includes("executable");
    const hasRecoverableSource = Boolean(blobUrl || gmailUrl || sourceUrl || base64Data);
    const canOfferPdfOverride = isPdf && !isCritical && !data.extension_spoofed &&
      !containsEmbeddedExecutable && hasRecoverableSource;
    const canOfferImageOverride = Boolean(POLICY &&
      POLICY.canOfferUnverifiedImageDownload(data, hasRecoverableSource));
    pendingPdfOverride = canOfferPdfOverride ? { filename, blobUrl, gmailUrl, sourceUrl: sourceUrl || gmailUrl, base64Data, mimeType } : null;
    pendingImageOverride = canOfferImageOverride ? { filename, blobUrl, gmailUrl, sourceUrl: sourceUrl || gmailUrl, base64Data, mimeType } : null;
    downloadUnverifiedBtn.hidden = !canOfferPdfOverride;
    downloadUnverifiedImageBtn.hidden = !canOfferImageOverride;

    if (isThreat) {
      const isExecutable = String(data.threat_vector || "").includes("Executable");
      const confirmedFamilyAlert = isExecutable && (risk === "HIGH" || risk === "CRITICAL");
      const reviewOnly = !confirmedFamilyAlert;
      cardEl.className = reviewOnly ? "tl-card active review" : "tl-card active threat";
      pillDot.style.background = reviewOnly ? "#f59e0b" : "#f43f5e";
      pillDot.style.boxShadow = reviewOnly ? "0 0 10px #f59e0b" : "0 0 10px #f43f5e";
      pillLabel.textContent = reviewOnly ? `⚠️ Held for Review: ${filename}` : `🚨 High-Confidence Family Match: ${filename}`;
      verdictBanner.className = reviewOnly ? "verdict-banner verdict-review" : "verdict-banner verdict-threat";
      verdictText.textContent = reviewOnly ? `⏸ HELD FOR REVIEW: ${verdict}` : `🚨 FLAGGED: ${verdict}`;
      confidenceText.textContent = conf === null ? "Heuristic assessment • no model score" : `${conf}% model confidence`;
      summaryBox.textContent = isPdf
        ? `${ai.executive_summary || "The PDF was not automatically approved."} This PDF scan is heuristic and does not prove the document is malicious or safe. ${canOfferPdfOverride ? "Use “Download PDF anyway (unverified)” only if you trust the sender; this is a one-file manual override." : "High-risk PDF findings remain held."}`
        : canOfferImageOverride
          ? `${ai.executive_summary || "The image triggered a heuristic review."} This is a static image heuristic, not proof of malware. The LSB sample may be a false positive in an ordinary photo. If you recognize the image and trust its source, use “Download image anyway (unverified)” for this file only.`
          : `${ai.executive_summary || "The attachment triggered a static inspection policy."} Action: ${actionContext} held by the browser gate pending analyst review.`;

      if (blobUrl && !canOfferPdfOverride && !canOfferImageOverride) {
        window.dispatchEvent(new CustomEvent("THREATLENS_BLOB_VERDICT", {
          detail: { blobUrl, filename, action: "BLOCK" }
        }));
      }
    } else {
      cardEl.className = "tl-card active clean";
      pillDot.style.background = "#10b981";
      pillDot.style.boxShadow = "0 0 8px #10b981";
      pillLabel.textContent = `No configured indicators: ${filename}`;
      verdictBanner.className = "verdict-banner verdict-clean";
      verdictText.textContent = fromCache ? `⚡ REUSED PRIOR RESULT` : `NO CONFIGURED INDICATORS`;
      confidenceText.textContent = fromCache ? "0ms Reuse" : (conf === null ? "Heuristic assessment • no model score" : `${conf}% model confidence`);
      summaryBox.textContent = `${ai.executive_summary || "No configured indicator was found in the completed inspection."} This result is not a guarantee that the file is safe. Action: ${actionContext} may proceed under the configured low-risk media policy.`;

      if (blobUrl) {
        window.dispatchEvent(new CustomEvent("THREATLENS_BLOB_VERDICT", {
          detail: {
            blobUrl,
            filename,
            triggerDownload: !!triggerDownload,
            action: "ALLOW"
          }
        }));
      } else if (gmailUrl && triggerDownload && base64Data) {
        downloadBase64File(base64Data, mimeType, filename);
      }
    }
    return !isThreat;
  }

  downloadUnverifiedBtn.addEventListener("click", () => {
    const pending = pendingPdfOverride;
    if (!pending) return;
    const accepted = window.confirm(
      "Threat Lens could not fully verify this PDF. It may contain active or compressed content that the scanner does not understand. Download it only if you trust the sender. Continue with this one-file, unverified download?"
    );
    if (!accepted) return;

    if (pending.blobUrl) {
      window.dispatchEvent(new CustomEvent("THREATLENS_BLOB_VERDICT", {
        detail: { blobUrl: pending.blobUrl, filename: safeDownloadName(pending.filename), action: "USER_OVERRIDE" }
      }));
      summaryBox.textContent = "You chose to download this PDF without a safety verdict. Threat Lens did not mark it clean.";
      downloadUnverifiedBtn.hidden = true;
      pendingPdfOverride = null;
      return;
    }

    if (pending.base64Data && downloadBase64File(pending.base64Data, pending.mimeType || "application/pdf", pending.filename)) {
      summaryBox.textContent = "You chose to download this PDF without a safety verdict. Threat Lens did not mark it clean.";
      downloadUnverifiedBtn.hidden = true;
      pendingPdfOverride = null;
      return;
    }

    if (pending.sourceUrl) {
      chrome.runtime.sendMessage({
        type: "THREATLENS_USER_RELEASE_URL",
        url: pending.sourceUrl,
        filename: safeDownloadName(pending.filename)
      }, (response) => {
        if (chrome.runtime.lastError || !response || response.error) {
          summaryBox.textContent = "Manual download could not be started: " +
            ((response && response.error) || (chrome.runtime.lastError && chrome.runtime.lastError.message) || "Unknown error");
          return;
        }
        summaryBox.textContent = "You chose to download this PDF without a safety verdict. Threat Lens did not mark it clean.";
        downloadUnverifiedBtn.hidden = true;
        pendingPdfOverride = null;
      });
      return;
    }
    summaryBox.textContent = "No recoverable original attachment is available for this PDF.";
  });

  downloadUnverifiedImageBtn.addEventListener("click", () => {
    const pending = pendingImageOverride;
    if (!pending) return;

    const accepted = window.confirm(
      "Threat Lens flagged this image using a heuristic check (for example, an LSB text sample). This can happen with ordinary photos and is not proof the image is malicious. Continue with a one-file unverified download only if you recognize and trust the image source?"
    );
    if (!accepted) return;

    if (pending.blobUrl) {
      window.dispatchEvent(new CustomEvent("THREATLENS_BLOB_VERDICT", {
        detail: { blobUrl: pending.blobUrl, filename: safeDownloadName(pending.filename), action: "USER_OVERRIDE" }
      }));
      summaryBox.textContent = "You chose to download this image without a safety verdict. Threat Lens did not mark it clean.";
      downloadUnverifiedImageBtn.hidden = true;
      pendingImageOverride = null;
      return;
    }

    if (pending.base64Data && downloadBase64File(pending.base64Data, pending.mimeType || "application/octet-stream", pending.filename)) {
      summaryBox.textContent = "You chose to download this image without a safety verdict. Threat Lens did not mark it clean.";
      downloadUnverifiedImageBtn.hidden = true;
      pendingImageOverride = null;
      return;
    }

    if (pending.sourceUrl) {
      chrome.runtime.sendMessage({
        type: "THREATLENS_USER_RELEASE_URL",
        url: pending.sourceUrl,
        filename: safeDownloadName(pending.filename)
      }, (response) => {
        if (chrome.runtime.lastError || !response || response.error) {
          summaryBox.textContent = "Manual image download could not be started: " +
            ((response && response.error) || (chrome.runtime.lastError && chrome.runtime.lastError.message) || "Unknown error");
          return;
        }
        summaryBox.textContent = "You chose to download this image without a safety verdict. Threat Lens did not mark it clean.";
        downloadUnverifiedImageBtn.hidden = true;
        pendingImageOverride = null;
      });
      return;
    }
    summaryBox.textContent = "No recoverable original image is available for this attachment.";
  });

  function processInterceptedPayload(payload) {
    const { blobUrl, filename, mimeType, originalSize, magicHex, base64Data } = payload;
    showScanningUI(filename, originalSize, magicHex);

    chrome.runtime.sendMessage(
      {
        type: "THREATLENS_ANALYZE_FILE",
        filename,
        mimeType,
        originalSize,
        base64Data
      },
      (response) => {
        if (chrome.runtime.lastError || !response || response.error) {
          const errMsg = (response && response.error) || (chrome.runtime.lastError && chrome.runtime.lastError.message) || "Backend unreachable";
          verdictBanner.className = "verdict-banner verdict-threat";
          verdictText.textContent = "⚠️ TRIAGE ERROR";
          confidenceText.textContent = "Held";
          summaryBox.textContent = `Could not verify file safety (${errMsg}). Check Executive Console.`;
          return;
        }
        renderVerdictUI(filename, response.data, { blobUrl, base64Data, mimeType, triggerDownload: true });
      }
    );
  }

  window.addEventListener("THREATLENS_INTERCEPTED_BLOB", (event) => {
    if (event.detail) {
      processInterceptedPayload(event.detail);
    }
  });

  window.addEventListener("THREATLENS_INTERCEPTED_GMAIL_URL", (event) => {
    const { url, filename } = event.detail || {};
    if (!url) return;

    const key = normalizeAttachmentKey(url, filename);
    const cached = sessionAttachmentCache.get(key) ||
      (lastPreviewedAttachment && (url.includes("googleusercontent.com") || url.includes("view=att")) ? lastPreviewedAttachment : null);

    if (cached) {
      renderVerdictUI(cached.filename || filename, cached.verdictData, {
        gmailUrl: url,
        sourceUrl: url,
        base64Data: cached.base64Data,
        mimeType: cached.mimeType,
        triggerDownload: cached.isClean,
        actionContext: "Download",
        fromCache: true
      });
      return;
    }

    scanGmailUrlAndAct(url, filename || "gmail_attachment", {
      triggerDownload: true,
      actionContext: "Download"
    });
  });

  chrome.runtime.onMessage.addListener((message) => {
    if (message.type === "THREATLENS_BG_SCAN_START") {
      showScanningUI(message.filename, message.sizeBytes || 0, "BROWSER_DOWNLOAD_GATE");
    } else if (message.type === "THREATLENS_BG_SCAN_RESULT") {
      renderVerdictUI(message.filename, message.data, {
        base64Data: message.base64Data,
        mimeType: message.mimeType,
        sourceUrl: message.sourceUrl,
        gmailUrl: message.sourceUrl,
        triggerDownload: !isThreatVerdict(message.data),
        actionContext: "Download"
      });
    } else if (message.type === "THREATLENS_BG_SCAN_ERROR") {
      cardEl.className = "tl-card active threat";
      verdictBanner.className = "verdict-banner verdict-threat";
      verdictText.textContent = "🚨 UNVERIFIED DOWNLOAD HELD";
      summaryBox.textContent = `Download aborted because scan failed: ${message.error}`;
    }
  });

  function parseGmailDownloadUrlAttr(raw) {
    if (!raw) return null;
    const httpIdx = raw.indexOf(":http");
    if (httpIdx === -1) return null;
    const url = raw.substring(httpIdx + 1);
    const prefix = raw.substring(0, httpIdx);
    const firstColon = prefix.indexOf(":");
    if (firstColon === -1) {
      return { mimeType: "application/octet-stream", filename: prefix || "gmail_attachment", url };
    }
    return {
      mimeType: prefix.substring(0, firstColon) || "application/octet-stream",
      filename: prefix.substring(firstColon + 1) || "gmail_attachment",
      url
    };
  }

  function paintGmailCardBadge(cardNode, state, labelText) {
    let badge = cardNode.querySelector(".tl-inline-badge");
    if (!badge) {
      badge = document.createElement("div");
      badge.className = "tl-inline-badge";
      badge.style.cssText = "position:absolute; top:4px; left:4px; z-index:999; padding:2px 7px; border-radius:6px; font-size:10px; font-weight:700; font-family:monospace; pointer-events:none; box-shadow:0 2px 8px rgba(0,0,0,0.4);";
      if (getComputedStyle(cardNode).position === "static") {
        cardNode.style.position = "relative";
      }
      cardNode.appendChild(badge);
    }
    if (state === "SCANNING") {
      badge.style.background = "rgba(3, 7, 18, 0.92)";
      badge.style.color = "#38bdf8";
      badge.style.border = "1px solid #38bdf8";
      badge.textContent = labelText || "⏳ Scanning...";
    } else if (state === "BLOCK") {
      badge.style.background = "rgba(136, 19, 55, 0.96)";
      badge.style.color = "#fda4af";
      badge.style.border = "1px solid #f43f5e";
      badge.textContent = labelText || "⏸ HELD FOR REVIEW";
      cardNode.style.outline = "2px solid #f43f5e";
      cardNode.style.filter = "grayscale(60%)";
    } else if (state === "ALLOW") {
      badge.style.background = "rgba(6, 78, 59, 0.95)";
      badge.style.color = "#6ee7b7";
      badge.style.border = "1px solid #10b981";
      badge.textContent = labelText || "NO CONFIGURED INDICATORS";
      cardNode.style.outline = "2px solid #10b981";
    } else {
      badge.style.background = "rgba(15, 23, 42, 0.88)";
      badge.style.color = "#38bdf8";
      badge.style.border = "1px solid rgba(56, 189, 248, 0.45)";
      badge.textContent = labelText || "🛡️ Threat Lens Gate";
    }
  }

  function scanGmailUrlAndAct(url, filename, opts = {}) {
    const { cardNode, clickedTarget, isDownloadButton, triggerDownload } = opts;
    const cacheKey = normalizeAttachmentKey(url, filename);

    if (sessionAttachmentCache.has(cacheKey)) {
      const cached = sessionAttachmentCache.get(cacheKey);
      renderVerdictUI(cached.filename || filename, cached.verdictData, {
        gmailUrl: url,
        base64Data: cached.base64Data,
        mimeType: cached.mimeType,
        triggerDownload: !!(cached.isClean && (isDownloadButton || triggerDownload)),
        actionContext: isDownloadButton || triggerDownload ? "Download" : "Preview & Open",
        fromCache: true
      });
      if (cached.isClean && !isDownloadButton && clickedTarget) {
        lastPreviewedAttachment = cached;
        setTimeout(() => {
          clickedTarget.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, cancelable: true, view: window }));
          clickedTarget.dispatchEvent(new MouseEvent("mouseup", { bubbles: true, cancelable: true, view: window }));
          clickedTarget.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, view: window }));
        }, 40);
      }
      return;
    }

    const actionLabel = isDownloadButton || triggerDownload ? "Download Gate" : "Preview Gate";
    showScanningUI(filename, 0, "GMAIL_ATTACHMENT", actionLabel);

    if (cardNode) {
      cardNode.dataset.threatlensVerdict = "SCANNING";
      paintGmailCardBadge(cardNode, "SCANNING", "⏳ Scanning...");
    }

    chrome.runtime.sendMessage(
      {
        type: "THREATLENS_ANALYZE_URL",
        url: url,
        filename: filename
      },
      (response) => {
        if (chrome.runtime.lastError || !response || response.error) {
          const errMsg = (response && response.error) || (chrome.runtime.lastError && chrome.runtime.lastError.message) || "Scan failed";
          if (cardNode) {
            delete cardNode.dataset.threatlensVerdict;
            paintGmailCardBadge(cardNode, "BLOCK", "⚠️ Scan Error");
          }
          verdictBanner.className = "verdict-banner verdict-threat";
          verdictText.textContent = "⚠️ SCAN ERROR";
          confidenceText.textContent = "Blocked";
          summaryBox.textContent = `Attachment held because verification failed: ${errMsg}`;
          return;
        }

        const isClean = renderVerdictUI(filename, response.data, {
          gmailUrl: url,
          sourceUrl: url,
          base64Data: response.base64Data,
          mimeType: response.mimeType,
          triggerDownload: !!(isDownloadButton || triggerDownload),
          actionContext: isDownloadButton || triggerDownload ? "Download" : "Preview & Open"
        });

        const cacheEntry = {
          isClean,
          verdictData: response.data,
          base64Data: response.base64Data,
          mimeType: response.mimeType,
          filename,
          gmailUrl: url
        };
        sessionAttachmentCache.set(cacheKey, cacheEntry);
        if (isClean && !isDownloadButton) {
          lastPreviewedAttachment = cacheEntry;
        }

        if (cardNode) {
          if (isClean) {
            cardNode.dataset.threatlensVerdict = "ALLOW";
            paintGmailCardBadge(cardNode, "ALLOW", "NO CONFIGURED INDICATORS");
            if (!isDownloadButton && clickedTarget) {
              setTimeout(() => {
                clickedTarget.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, cancelable: true, view: window }));
                clickedTarget.dispatchEvent(new MouseEvent("mouseup", { bubbles: true, cancelable: true, view: window }));
                clickedTarget.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, view: window }));
              }, 80);
            }
          } else {
            cardNode.dataset.threatlensVerdict = "BLOCK";
            paintGmailCardBadge(cardNode, "BLOCK", "⏸ HELD FOR REVIEW");
          }
        }
      }
    );
  }

  if (location.hostname === "mail.google.com") {
    const observer = new MutationObserver(() => {
      document.querySelectorAll("[download_url]").forEach((card) => {
        if (!card.dataset.threatlensHooked) {
          card.dataset.threatlensHooked = "1";
          const parsed = parseGmailDownloadUrlAttr(card.getAttribute("download_url"));
          if (parsed && parsed.url) {
            const key = normalizeAttachmentKey(parsed.url, parsed.filename);
            if (sessionAttachmentCache.has(key)) {
              const cached = sessionAttachmentCache.get(key);
              card.dataset.threatlensVerdict = cached.isClean ? "ALLOW" : "BLOCK";
              paintGmailCardBadge(card, cached.isClean ? "ALLOW" : "BLOCK", cached.isClean ? "NO CONFIGURED INDICATORS" : "⏸ HELD FOR REVIEW");
              return;
            }
          }
          paintGmailCardBadge(card, "STANDBY", "🛡️ Threat Lens Gate");
        }
      });
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });

    const interceptGmailEvent = (e) => {
      if (!e.isTrusted) return;

      const dialogNode = e.target.closest("div[role='dialog']");
      if (dialogNode && lastPreviewedAttachment) {
        const dlBtn = e.target.closest(
          "[data-tooltip*='Download'], [aria-label*='Download'], [data-tooltip*='download'], [aria-label*='download']"
        );
        if (dlBtn) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();

          if (e.type === "click" || e.type === "mousedown") {
            renderVerdictUI(lastPreviewedAttachment.filename, lastPreviewedAttachment.verdictData, {
              gmailUrl: lastPreviewedAttachment.gmailUrl,
              base64Data: lastPreviewedAttachment.base64Data,
              mimeType: lastPreviewedAttachment.mimeType,
              triggerDownload: lastPreviewedAttachment.isClean,
              actionContext: "Download",
              fromCache: true
            });
          }
          return;
        }
      }

      const cardNode = e.target.closest("[download_url]");
      if (cardNode) {
        const verdictState = cardNode.dataset.threatlensVerdict;
        const parsed = parseGmailDownloadUrlAttr(cardNode.getAttribute("download_url"));
        const isDownloadButton = !!e.target.closest(
          "[data-tooltip*='Download'], [aria-label*='Download'], [data-tooltip*='download'], [aria-label*='download'], .aSK, .aQv, a[download]"
        );

        if (verdictState === "ALLOW") {
          if (isDownloadButton && parsed && parsed.url) {
            e.preventDefault();
            e.stopPropagation();
            e.stopImmediatePropagation();
            if (e.type === "click" || e.type === "mousedown") {
              scanGmailUrlAndAct(parsed.url, parsed.filename, {
                cardNode,
                clickedTarget: e.target,
                isDownloadButton: true
              });
            }
          }
          if (!isDownloadButton && parsed && parsed.url) {
            const key = normalizeAttachmentKey(parsed.url, parsed.filename);
            if (sessionAttachmentCache.has(key)) {
              lastPreviewedAttachment = sessionAttachmentCache.get(key);
            }
          }
          return;
        }

        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();

        if (verdictState === "BLOCK") {
          if (e.type === "click" || e.type === "mousedown") {
            cardEl.className = "tl-card active threat";
            verdictBanner.className = "verdict-banner verdict-threat";
            verdictText.textContent = "⏸ HELD FOR REVIEW ATTACHMENT";
            summaryBox.textContent = "This attachment was not approved for automatic release. Threat Lens did not approve automatic release. Use an independent analysis path before opening.";
          }
          return;
        }

        if (verdictState === "SCANNING") {
          return;
        }

        if ((e.type === "mousedown" || e.type === "click") && parsed && parsed.url) {
          scanGmailUrlAndAct(parsed.url, parsed.filename, {
            cardNode,
            clickedTarget: e.target,
            isDownloadButton
          });
        }
        return;
      }

      const inlineImg = e.target.closest(".a3s img");
      if (inlineImg && inlineImg.src && (inlineImg.naturalWidth > 64 || inlineImg.width > 64)) {
        const imgState = inlineImg.dataset.threatlensVerdict;
        if (imgState === "ALLOW") return;

        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();

        if (imgState === "BLOCK" || imgState === "SCANNING") return;

        if (e.type === "mousedown" || e.type === "click") {
          inlineImg.dataset.threatlensVerdict = "SCANNING";
          const imgName = inlineImg.getAttribute("alt") || "inline_email_image.png";
          scanGmailUrlAndAct(inlineImg.src, imgName, {
            cardNode: inlineImg.parentElement || inlineImg,
            clickedTarget: inlineImg,
            isDownloadButton: false
          });
        }
      }
    };

    window.addEventListener("mousedown", interceptGmailEvent, true);
    window.addEventListener("mouseup", interceptGmailEvent, true);
    window.addEventListener("click", interceptGmailEvent, true);
  }
})();
