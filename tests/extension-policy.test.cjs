const test = require("node:test");
const assert = require("node:assert/strict");
const policy = require("../extension/policy.js");

function eligibleMedia(overrides = {}) {
  return {
    risk_level: "LOW",
    triage_status: "NO_CONFIGURED_INDICATORS",
    automatic_release_eligible: true,
    extension_spoofed: false,
    inspection_coverage: { complete: true },
    ...overrides
  };
}

test("allows only an explicitly eligible complete low-risk result", () => {
  assert.equal(policy.isAutoReleaseEligible(eligibleMedia()), true);
});

test("fails closed for absent, malformed, or legacy results", () => {
  assert.equal(policy.isAutoReleaseEligible(null), false);
  assert.equal(policy.isAutoReleaseEligible({ verdict: "CLEAN" }), false);
  assert.equal(policy.isAutoReleaseEligible({ risk_level: "LOW" }), false);
});

test("holds unknown and suspicious findings", () => {
  assert.equal(policy.isAutoReleaseEligible(eligibleMedia({ risk_level: "UNKNOWN" })), false);
  assert.equal(policy.isAutoReleaseEligible(eligibleMedia({ risk_level: "MEDIUM" })), false);
  assert.equal(policy.isAutoReleaseEligible(eligibleMedia({ triage_status: "REVIEW_REQUIRED" })), false);
});

test("holds extension spoofing and incomplete content inspection", () => {
  assert.equal(policy.isAutoReleaseEligible(eligibleMedia({ extension_spoofed: true })), false);
  assert.equal(policy.isAutoReleaseEligible(eligibleMedia({ inspection_coverage: { complete: false } })), false);
  assert.equal(policy.isAutoReleaseEligible(eligibleMedia({ inspection_coverage: null })), false);
});

test("holds PDF and PE results unless explicitly eligible", () => {
  assert.equal(policy.isAutoReleaseEligible(eligibleMedia({ document_metrics: { full_object_scan: false }, automatic_release_eligible: false })), false);
  assert.equal(policy.isAutoReleaseEligible(eligibleMedia({ threat_vector: "Executable Binary Analysis", automatic_release_eligible: false })), false);
});

test("offers a one-file manual override for complete medium-risk raster images", () => {
  assert.equal(policy.canOfferUnverifiedImageDownload({
  threat_vector: "Vector B (Auxiliary Media Inspection)",
  detected_format: "JPEG Image",
  risk_level: "MEDIUM",
  extension_spoofed: false,
  inspection_coverage: { complete: true }
}, true), true);
});

test("does not offer an image override for high-risk, spoofed, partial, or unsupported files", () => {
  const base = {
  threat_vector: "Vector B (Auxiliary Media Inspection)",
  detected_format: "JPEG Image",
  risk_level: "MEDIUM",
  extension_spoofed: false,
  inspection_coverage: { complete: true }
};
  assert.equal(policy.canOfferUnverifiedImageDownload({ ...base, risk_level: "HIGH" }, true), false);
  assert.equal(policy.canOfferUnverifiedImageDownload({ ...base, extension_spoofed: true }, true), false);
  assert.equal(policy.canOfferUnverifiedImageDownload({ ...base, inspection_coverage: { complete: false } }, true), false);
  assert.equal(policy.canOfferUnverifiedImageDownload({ ...base, detected_format: "PDF Document" }, true), false);
  assert.equal(policy.canOfferUnverifiedImageDownload({ ...base, threat_vector: "Executable Binary Analysis" }, true), false);
  assert.equal(policy.canOfferUnverifiedImageDownload(base, false), false);
});
