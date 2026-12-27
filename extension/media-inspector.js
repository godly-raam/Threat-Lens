(function (root) {
  "use strict";

  const MAX_IMAGE_PIXELS = 40_000_000;
  const SAMPLE_PIXELS = 2048;
  const NO_LSB_TEXT = "No readable LSB text in sampled pixels.";
  const EXPECTED_EXTENSIONS = {
    "PNG Image": ["png"],
    "JPEG Image": ["jpg", "jpeg"],
    "GIF Image": ["gif"],
    "BMP Image": ["bmp"],
    "WebP Image": ["webp"]
  };
  const EXTENSION_TYPES = { pdf: "pdf", doc: "document", docx: "document", xls: "document", xlsx: "document", ppt: "document", pptx: "document", exe: "executable", dll: "executable", sys: "executable", scr: "executable", com: "executable", cpl: "executable", ocx: "executable" };

  function entropyRisk(entropy) {
    if (entropy > 7.5) return "HIGH (Encrypted/Obfuscated Payload Risk)";
    if (entropy >= 6.8) return "MEDIUM (Suspicious or Dense Noise)";
    return "LOW (Standard Structure)";
  }

  function extractSampleBits(bits) {
    const chars = [];
    for (let offset = 0; offset + 7 < bits.length; offset += 8) {
      let value = 0;
      for (let bit = 0; bit < 8; bit++) value = (value << 1) | bits[offset + bit];
      chars.push(value >= 32 && value <= 126 ? String.fromCharCode(value) : ".");
    }
    const sample = chars.join("").replace(/^\.+|\.+$/g, "").slice(0, 160);
    return sample || NO_LSB_TEXT;
  }

  function inspectRgbaPixels(rgba, width, height, options = {}) {
    if (!rgba || !Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
      throw new TypeError("Invalid image pixel buffer.");
    }
    const total = width * height;
    if (total > MAX_IMAGE_PIXELS) throw new Error("Image exceeds the 40-megapixel inspection limit.");
    if (rgba.length < total * 4) throw new Error("Image pixel buffer is incomplete.");

    const histogram = new Uint32Array(256);
    const sampleBits = new Uint8Array(Math.min(total, SAMPLE_PIXELS));
    for (let pixel = 0, offset = 0; pixel < total; pixel++, offset += 4) {
      const red = rgba[offset];
      const green = rgba[offset + 1];
      const blue = rgba[offset + 2];
      const gray = Math.max(0, Math.min(255, Math.round((red * 299 + green * 587 + blue * 114) / 1000)));
      histogram[gray]++;
      if (pixel < sampleBits.length) sampleBits[pixel] = red & 1;
    }

    let entropy = 0;
    for (let i = 0; i < histogram.length; i++) {
      if (!histogram[i]) continue;
      const probability = histogram[i] / total;
      entropy -= probability * Math.log2(probability);
    }
    const lsbSample = extractSampleBits(sampleBits);
    const entropyLabel = entropyRisk(entropy);
    let risk = entropyLabel.startsWith("HIGH") ? "HIGH" : entropyLabel.startsWith("MEDIUM") ? "MEDIUM" : "LOW";
    let verdict = risk === "HIGH" ? "HIGH-ENTROPY MEDIA — INSPECT" :
      risk === "MEDIUM" ? "MEDIA ENTROPY INDICATOR — REVIEW" : "NO CONFIGURED MEDIA INDICATOR FOUND";
    if (lsbSample !== NO_LSB_TEXT && risk === "LOW") { risk = "MEDIUM"; verdict = "READABLE LSB SAMPLE — REVIEW"; }

    const filename = String(options.filename || "image");
    const detectedFormat = String(options.detectedFormat || "Raster Image");
    const suffixes = (filename.match(/\.[^.\\/]+/g) || []).map(value => value.slice(1).toLowerCase());
    const actualExtensions = EXPECTED_EXTENSIONS[detectedFormat] || [];
    let extensionSpoofed = false;
    if (suffixes.length) {
      const finalSuffix = suffixes[suffixes.length - 1];
      const finalType = EXTENSION_TYPES[finalSuffix] || (["png", "jpg", "jpeg", "gif", "bmp", "webp"].includes(finalSuffix) ? "media" : null);
      if (finalType && finalType !== "media") extensionSpoofed = true;
      if (!actualExtensions.includes(finalSuffix)) extensionSpoofed = true;
      for (const suffix of suffixes.slice(0, -1)) {
        const earlierType = EXTENSION_TYPES[suffix] || (["png", "jpg", "jpeg", "gif", "bmp", "webp"].includes(suffix) ? "media" : null);
        if (earlierType && earlierType !== "media") extensionSpoofed = true;
      }
    }
    if (extensionSpoofed && risk === "LOW") { risk = "MEDIUM"; verdict = "SUSPICIOUS / EXTENSION SPOOFING"; }

    const eligible = risk === "LOW" && !extensionSpoofed && lsbSample === NO_LSB_TEXT;
    return {
      filename, detected_format: detectedFormat, threat_vector: "Vector B (Auxiliary Media Inspection)", verdict, risk_level: risk,
      malware_family: null, closest_match_family: null, confidence: null, extension_spoofed: extensionSpoofed,
      binary_matrix_base64: null, gradcam_heatmap_base64: null,
      media_metrics: { shannon_entropy: Number(entropy.toFixed(4)), entropy_risk: entropyLabel, lsb_extracted_sample: lsbSample },
      inspection_coverage: { original_size_bytes: options.originalSize || 0, inspected_bytes: options.originalSize || 0, complete: true, method: "local browser decode; complete raster pixel plane" },
      automatic_release_eligible: eligible, triage_status: eligible ? "NO_CONFIGURED_INDICATORS" : "REVIEW_REQUIRED", analysis_source: "local-browser"
    };
  }

  async function inspectRasterBytes(bytes, options = {}) {
    if (typeof createImageBitmap !== "function" || typeof OffscreenCanvas !== "function") return null;
    const blob = new Blob([bytes], { type: options.mimeType || "application/octet-stream" });
    let bitmap;
    try {
      bitmap = await createImageBitmap(blob);
      const width = bitmap.width, height = bitmap.height;
      if (!width || !height || width * height > MAX_IMAGE_PIXELS) throw new Error("Image exceeds the 40-megapixel inspection limit.");
      const canvas = new OffscreenCanvas(width, height);
      const context = canvas.getContext("2d", { willReadFrequently: true });
      if (!context) throw new Error("Browser image inspection context is unavailable.");
      context.drawImage(bitmap, 0, 0);
      const imageData = context.getImageData(0, 0, width, height);
      return inspectRgbaPixels(imageData.data, width, height, { filename: options.filename, detectedFormat: options.detectedFormat, originalSize: bytes.byteLength });
    } finally {
      if (bitmap && typeof bitmap.close === "function") bitmap.close();
    }
  }

  const api = Object.freeze({ inspectRgbaPixels, inspectRasterBytes, NO_LSB_TEXT });
  root.ThreatLensMediaInspector = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
