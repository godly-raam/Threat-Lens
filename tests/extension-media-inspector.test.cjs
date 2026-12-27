const test = require("node:test");
const assert = require("node:assert/strict");
const { inspectRgbaPixels, NO_LSB_TEXT } = require("../extension/media-inspector.js");

function makeRgba(width, height, pixelFn) {
  const out = new Uint8ClampedArray(width * height * 4);
  for (let p = 0; p < width * height; p++) {
    const [r, g, b, a = 255] = pixelFn(p);
    out[p * 4] = r; out[p * 4 + 1] = g; out[p * 4 + 2] = b; out[p * 4 + 3] = a;
  }
  return out;
}

test("local media inspector recognizes a complete low-entropy JPEG sample", () => {
  const pixels = makeRgba(64, 64, () => [80, 80, 80, 255]);
  const result = inspectRgbaPixels(pixels, 64, 64, { filename: "photo.jpg", detectedFormat: "JPEG Image", originalSize: 4096 });
  assert.equal(result.risk_level, "LOW");
  assert.equal(result.automatic_release_eligible, true);
  assert.equal(result.inspection_coverage.complete, true);
  assert.equal(result.analysis_source, "local-browser");
  assert.equal(result.media_metrics.lsb_extracted_sample, NO_LSB_TEXT);
});

test("local media inspector holds high-entropy images for review", () => {
  let seed = 123456789;
  const pixels = makeRgba(64, 64, () => { seed = (1664525 * seed + 1013904223) >>> 0; const v = (seed >>> 24) & 255; return [v, v, v, 255]; });
  const result = inspectRgbaPixels(pixels, 64, 64, { filename: "photo.png", detectedFormat: "PNG Image", originalSize: 16384 });
  assert.equal(result.risk_level, "HIGH");
  assert.equal(result.automatic_release_eligible, false);
  assert.equal(result.triage_status, "REVIEW_REQUIRED");
});

test("local media inspector flags extension spoofing", () => {
  const pixels = makeRgba(32, 32, () => [80, 80, 80, 255]);
  const result = inspectRgbaPixels(pixels, 32, 32, { filename: "invoice.pdf", detectedFormat: "PNG Image", originalSize: 4096 });
  assert.equal(result.extension_spoofed, true);
  assert.equal(result.risk_level, "MEDIUM");
  assert.equal(result.automatic_release_eligible, false);
});

test("local media inspector rejects incomplete and oversized pixel buffers", () => {
  assert.throws(() => inspectRgbaPixels(new Uint8ClampedArray(8), 2, 2), /incomplete/);
  assert.throws(() => inspectRgbaPixels(new Uint8ClampedArray(4), 7000, 7000), /40-megapixel/);
});
