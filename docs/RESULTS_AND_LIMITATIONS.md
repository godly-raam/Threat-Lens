# Results, interpretation & limitations

## Risk labels are triage signals

| Label | Meaning in this project | Recommended treatment |
| --- | --- | --- |
| LOW | No configured indicator was raised in the inspected content | Retain normal security controls; do not call the file guaranteed safe |
| MEDIUM | A heuristic or model family candidate needs review | Inspect evidence and provenance |
| HIGH | A high-risk configured signal was found | Keep held and investigate independently |
| CRITICAL | A high-risk combination was found | Keep held and escalate |
| UNKNOWN | Available evidence is insufficient for a reliable classification | Do not interpret as benign; use another analysis path |

risk_level is separate from triage_status and automatic_release_eligible. A low label alone does not authorize automatic release.

## Coverage matters

The response's inspection_coverage describes the input size, inspected size, and whether the configured inspection completed. PE inference uses a projection of up to the first 256 KiB. The browser extension may capture a bounded portion of a large attachment. Backend PDF screening is limited to 2 MiB plus decompressed Flate streams; extension PDF screening uses visible bytes only. A partial result is not a clean result.

## Vector-specific interpretation

### PE classifier

- The classifier predicts one of 25 configured MalImg family labels.
- Its confidence is the top softmax score.
- The current 70% and 80% cutoffs are heuristic triage bands.
- The model is closed-set and may not know unseen families or benign software outside its training distribution.
- `model_energy` is an uncalibrated logit-energy signal. Do not treat it as a probability without threshold calibration.
- Grad-CAM is an attribution aid: it visualizes regions influencing the family score. It does not locate executable instructions or prove malicious behavior.
- `pe_metrics` adds static context (section entropy, imports, packer hints, Authenticode presence). These are indicators, not verdicts.

### Raster image heuristics

- Shannon entropy describes pixel-value distribution, not intent.
- High entropy can be normal in detailed or noisy images.
- A small LSB sample can produce printable characters by chance.
- The current LSB check samples up to 2,048 red-channel bits; it is not a full steganalysis engine.
- These signals can produce false positives, including on ordinary photographs.

### PDF token checks

- The backend scanner searches visible bytes and Flate-decompressed streams, and walks parsed objects with `pypdf` when the file is readable; the extension scans visible bytes only.
- Encrypted or unsupported filters may hide indicators.
- A marker can be benign in context; a match is not proof that an exploit executed.
- No selected markers means only that this specific scan did not find its configured tokens.

### Model evaluation

Use `scripts/evaluate_model.py` on a held-out dataset and follow `docs/EVALUATION.md`. No validated metrics are published yet.

## Browser override behavior

The Edge extension exposes narrow, explicit user-confirmed unverified-download actions:
- Non-critical PDF findings may expose a PDF override when a recoverable source exists and the file is not flagged as spoofed or embedded-executable.
- Complete, non-spoofed, medium-risk raster results may expose an image override.
- High-risk, critical, spoofed, incomplete, or unsupported items remain held.

An override is one file only. It does not change the verdict to clean, persist an allowlist, or prove safety. Users should proceed only when they independently trust the source.

## What Threat Lens does not do

- It does not execute uploaded programs or detonate files in a sandbox.
- It does not provide operating-system quarantine or endpoint isolation.
- It does not verify Authenticode signatures or validate certificate chains; it only reports whether the directory entry is present.
- It does not guarantee interception of every Gmail, WhatsApp Web, or browser download path.
- It does not perform full PDF object parsing or rendering.
- It does not publish validated model accuracy, recall, precision, false-positive rate, or false-negative rate.
- It is not a substitute for antivirus, EDR, sandboxing, or a SIEM.

## What must be measured before performance claims

Use a held-out evaluation set with benign files, known malware families, unseen families, packed binaries, and representative supported formats. Avoid overlap between training and evaluation samples. Report per-family precision and recall, macro-F1 and weighted-F1, confusion matrix, false-positive and false-negative rates, calibration analysis, p50 and p95 inference latency, and test-set composition/source/licensing/split methodology.

Never calculate model performance from the synthetic fixtures in samples/generated/.
