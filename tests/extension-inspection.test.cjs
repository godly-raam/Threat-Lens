const test = require("node:test");
const assert = require("node:assert/strict");
const inspection = require("../extension/inspection.js");

function bytes(str) {
  return Uint8Array.from(str, c => c.charCodeAt(0));
}

test("detectMagic recognizes supported signatures and rejects unknown content", () => {
  assert.equal(inspection.detectMagic(bytes("%PDF-1.7")).kind, "pdf");
  assert.equal(inspection.detectMagic(Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])).format, "PNG Image");
  assert.equal(inspection.detectMagic(bytes("MZ")).kind, "executable");
  assert.equal(inspection.detectMagic(bytes("hello")).kind, "unknown");
});

test("sanitizeDownloadFilename strips paths and unsafe characters", () => {
  assert.equal(inspection.sanitizeDownloadFilename("../../evil<name>.pdf"), "evil_name_.pdf");
  assert.equal(inspection.sanitizeDownloadFilename(""), "unverified.pdf");
});

test("sender and attachment URL checks are narrowed to supported hosts", () => {
  assert.equal(inspection.isAllowedSenderUrl("https://mail.google.com/mail/u/0/"), true);
  assert.equal(inspection.isAllowedSenderUrl("https://web.whatsapp.com/"), true);
  assert.equal(inspection.isAllowedSenderUrl("https://example.com/"), false);
  assert.equal(inspection.isReleaseSenderUrl("https://mail.google.com/"), true);
  assert.equal(inspection.isReleaseSenderUrl("https://web.whatsapp.com/"), false);
  assert.equal(inspection.isSupportedAttachmentUrl("https://mail.google.com/attachment"), true);
  assert.equal(inspection.isSupportedAttachmentUrl("https://example.com/file"), false);
});

test("PDF scanner reports selected tokens and embedded executables", () => {
  const clean = inspection.inspectPdfBuffer(bytes("%PDF-1.4\n/Type /Page\n%%EOF"), "clean.pdf");
  assert.equal(clean.risk_level, "UNKNOWN");
  assert.equal(clean.automatic_release_eligible, false);

  const suspicious = inspection.inspectPdfBuffer(
    bytes("%PDF-1.4\n/OpenAction << /S /JavaScript /JS (x) >>\n%%EOF"),
    "suspicious.pdf"
  );
  assert.equal(suspicious.risk_level, "CRITICAL");
  assert.ok(suspicious.document_metrics.indicators.includes("/JavaScript"));
  assert.equal(suspicious.document_metrics.embedded_executable_marker, false);

  const embedded = inspection.inspectPdfBuffer(
    bytes("%PDF-1.4\nMZ" + "\x00".repeat(8) + "This program cannot be run in DOS mode."),
    "embedded.exe.pdf"
  );
  assert.equal(embedded.risk_level, "CRITICAL");
  assert.equal(embedded.document_metrics.embedded_executable_marker, true);
});

test("unsupported formats are held without being marked as extension spoofing", () => {
  const result = inspection.buildUnsupportedResult("notes.txt", "text/plain");
  assert.equal(result.extension_spoofed, false);
  assert.equal(result.unsupported_format, true);
  assert.equal(result.unsupported_extension, true);
  assert.equal(result.risk_level, "MEDIUM");
  assert.equal(result.automatic_release_eligible, false);
});
