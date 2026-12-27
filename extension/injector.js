(function () {
  const MAX_BLOB_CACHE = 60;
  const MIN_SCAN_BYTES = 128;
  const MAX_UPLOAD_BYTES = 4 * 1024 * 1024;
  const SLICE_HEADER_BYTES = 256 * 1024;

  const blobRegistry = new Map();
  const approvedBlobUrls = new Set();

  const originalCreateObjectURL = URL.createObjectURL;
  URL.createObjectURL = function (obj) {
    const objectUrl = originalCreateObjectURL.apply(this, arguments);
    try {
      if (obj instanceof Blob && obj.size >= MIN_SCAN_BYTES) {
        if (blobRegistry.size >= MAX_BLOB_CACHE) {
          blobRegistry.delete(blobRegistry.keys().next().value);
        }
        blobRegistry.set(objectUrl, {
          blob: obj,
          size: obj.size,
          type: obj.type || "application/octet-stream",
          name: obj.name || null,
          createdAt: Date.now()
        });
      }
    } catch (err) {
      // Never break host page rendering if indexing fails.
    }
    return objectUrl;
  };

  function blobToBase64(blob) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onloadend = () => {
        const res = String(reader.result || "");
        resolve(res.includes(",") ? res.split(",")[1] : res);
      };
      reader.onerror = reject;
      reader.readAsDataURL(blob);
    });
  }

  async function getMagicHex(blob) {
    const slice = blob.slice(0, 8);
    const buf = await slice.arrayBuffer();
    return Array.from(new Uint8Array(buf))
      .map(b => b.toString(16).padStart(2, "0").toUpperCase())
      .join(" ");
  }

  const originalAnchorClick = HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click = function () {
    const href = this.href || "";
    const downloadAttr = this.getAttribute("download");

    if (href.startsWith("blob:") && !approvedBlobUrls.has(href)) {
      const entry = blobRegistry.get(href);
      if (entry && (downloadAttr !== null || entry.size > 512)) {
        const filename = downloadAttr || entry.name || "whatsapp_payload.bin";
        const anchorRef = this;

        (async () => {
          try {
            const magicHex = await getMagicHex(entry.blob);
            const targetBlob = entry.blob.size > MAX_UPLOAD_BYTES
              ? entry.blob.slice(0, SLICE_HEADER_BYTES, entry.type)
              : entry.blob;
            const base64Data = await blobToBase64(targetBlob);

            window.dispatchEvent(new CustomEvent("THREATLENS_INTERCEPTED_BLOB", {
              detail: {
                blobUrl: href,
                filename,
                mimeType: entry.type,
                originalSize: entry.size,
                magicHex,
                base64Data
              }
            }));
          } catch (e) {
            approvedBlobUrls.add(href);
            originalAnchorClick.call(anchorRef);
          }
        })();

        return;
      }
    }

    return originalAnchorClick.apply(this, arguments);
  };

  window.addEventListener("THREATLENS_BLOB_VERDICT", (event) => {
    const { blobUrl, filename, action } = event.detail || {};
    if (!blobUrl) return;

    if (action === "ALLOW" || action === "USER_OVERRIDE") {
      approvedBlobUrls.add(blobUrl);
      const tempAnchor = document.createElement("a");
      tempAnchor.href = blobUrl;
      tempAnchor.download = filename || "verified_file";
      tempAnchor.style.display = "none";
      document.body.appendChild(tempAnchor);
      originalAnchorClick.call(tempAnchor);
      setTimeout(() => tempAnchor.remove(), 1000);
    } else if (action === "BLOCK") {
      blobRegistry.delete(blobUrl);
      try {
        URL.revokeObjectURL(blobUrl);
      } catch (e) {}
    }
  });
})();
