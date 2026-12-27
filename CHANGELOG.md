# Changelog

Notable project changes are recorded here. This changelog describes source changes and does not imply that a corresponding Microsoft Edge Store package has been published.

## 2.9.0 — Threat Lens rename and hardening

- Rename the project to Threat Lens and point repository links to godly-raam/Threat-Lens.
- Add a single `VERSION` file and `modules/config.py`; verify manifest, extension config, and Python version agree in tests.
- Split `main.py` into `modules/pdf_scanner.py`, `modules/briefing.py`, `modules/pe_inspector.py`, and `modules/config.py`; load the model lazily.
- Return `sha256` and `file_size` in every result; add `pe_metrics` and `model_energy`; add `/api/report`.
- Remove the filename-based MalImg shortcut from routing.
- Decompress Flate PDF streams and walk PDF objects with `pypdf` when available.
- Add PE section entropy, imports, packer hints, and Authenticode presence.
- Mark unsupported extension formats with `unsupported_format` instead of `extension_spoofed`.
- Add sender-origin checks in the extension service worker; move pure inspection logic to `extension/inspection.js` and settings to `extension/config.js`.
- Split dashboard CSS/JS into `assets/`; remove inline event handlers; escape HTML without DOM parsing.
- Add optional API key, in-memory rate limiting, request-ID logging, and structured request logs.
- Pin dependencies; add `requirements-dev.txt`, ruff/mypy config, CodeQL, Dependabot, and model evaluation script.
- Add endpoint, PDF scanner, PE inspector, briefing, evaluation, and extension inspection tests; update CI.
- Remove tracked model weights, `.exe` fixtures, duplicate demo files, screenshots, and the synthetic malware generator from the repository index; update `.gitignore`.
- Remove decorative comments and keep short why-comments.

## Unreleased

- Repository documentation refresh: project overview, architecture, API reference, demo guide, development guide, result limitations, release checklist, contribution guide, and security policy.
- Move generated demo fixtures into samples/generated/ and correct synthetic PDF fixture line endings.

## 2.8.1 — source candidate

- Add an explicit, one-file unverified image-download option for complete, non-spoofed, medium-risk raster reviews.
- Keep high-risk, spoofed, incomplete, and unsupported image results held.
- Add local browser raster inspection and dedicated policy/media-inspector tests.
- Add the explicit one-file PDF unverified-download option for eligible non-critical findings.
- Improve Edge scan messages and align the extension package version to 2.8.1.

## 2.8.0 — backend source

- Treat low-confidence PE family results as unknown rather than benign.
- Add inspection-coverage and explicit release-eligibility metadata.
- Keep PDF visible-token results review-required when no selected markers are found.
- Bound analysis concurrency and decoded image dimensions.
- Update privacy, release packaging, and analyst-dashboard wording.

## Historical versions

Earlier versions are represented in repository history and Microsoft Partner Center. Check the Store listing for the currently published package.
