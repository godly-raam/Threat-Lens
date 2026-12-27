(function (root) {
  "use strict";

  function isAutoReleaseEligible(result) {
    if (!result || typeof result !== "object") return false;
    if (result.automatic_release_eligible !== true) return false;
    if (result.triage_status !== "NO_CONFIGURED_INDICATORS") return false;
    if (String(result.risk_level || "UNKNOWN").toUpperCase() !== "LOW") return false;
    if (result.extension_spoofed === true) return false;
    if (!result.inspection_coverage || result.inspection_coverage.complete !== true) return false;
    return true;
  }

  function canOfferUnverifiedImageDownload(result, hasRecoverableSource) {
    if (!result || typeof result !== "object" || hasRecoverableSource !== true) return false;
    if (result.extension_spoofed === true) return false;
    if (String(result.risk_level || "UNKNOWN").toUpperCase() !== "MEDIUM") return false;
    if (!result.inspection_coverage || result.inspection_coverage.complete !== true) return false;

    var detectedFormat = String(result.detected_format || "").toLowerCase();
    var isRasterImage = [
      "png image", "jpeg image", "jpg image", "gif image", "bmp image", "webp image"
    ].includes(detectedFormat);
    var vector = String(result.threat_vector || "").toLowerCase();
    return isRasterImage && vector.includes("auxiliary media inspection");
  }

  var policy = Object.freeze({
    isAutoReleaseEligible: isAutoReleaseEligible,
    canOfferUnverifiedImageDownload: canOfferUnverifiedImageDownload
  });
  root.ThreatLensPolicy = policy;
  if (typeof module !== "undefined" && module.exports) module.exports = policy;
})(typeof globalThis !== "undefined" ? globalThis : this);
