# Project overview

## One-line description

Threat Lens is a research prototype for static triage of Windows PE binaries, raster images, and PDF documents, with a Manifest V3 browser extension for supported Gmail and WhatsApp Web attachment flows.

## The problem it explores

A file's name and extension do not reliably describe its content. Different formats expose different evidence: executable headers and byte patterns, image-pixel statistics, or PDF active-content structures. Threat Lens explores a multi-vector workflow that routes supported content to format-specific inspection and presents the result in a web dashboard or browser attachment panel.

## Who this is for

- Security students and researchers learning file triage and browser-extension interception.
- Developers exploring explainable image-based classification for PE-family research.
- Reviewers evaluating a demonstrable, multi-vector static-inspection prototype.

It is not positioned as a production security control for an organization's endpoints.

## The three inspection vectors

### Vector A — PE binary-family triage

1. Inspect the file signature and validate the PE structure.
2. Project up to the first 256 KiB of bytes into a fixed-width byte image.
3. Run the ResNet-50 classifier over 25 configured MalImg family labels.
4. Generate a Grad-CAM attribution map for the predicted class.
5. Return the family candidate, score, coverage, and a review recommendation.

The model is closed-set and its top softmax score is not a calibrated probability of maliciousness. All PE outputs require review.

### Vector B — raster image heuristics

1. Decode a supported PNG, JPEG, GIF, BMP, or WebP image.
2. Compute Shannon entropy over grayscale pixels.
3. Sample up to 2,048 red-channel LSBs and look for printable text.
4. Compare the detected format with the filename extension.
5. Report the heuristic signals and inspection coverage.

The Edge extension performs supported raster inspection locally when browser APIs permit it. A backend fallback exists for environments without the local browser APIs. High entropy or readable LSB output can be a false positive.

### Vector C — PDF structural triage

The scanner searches visible PDF bytes and Flate-decompressed streams for selected tokens such as JavaScript, open/additional actions, launch actions, embedded files, rich media, submit-form, and remote-go-to markers. The backend also walks PDF objects with `pypdf` when the file parses. It does not decode encrypted or unsupported filters, render the PDF, or emulate a PDF reader. A no-marker result remains unverified.

## Main product surfaces

| Surface | Technology | Responsibility |
| --- | --- | --- |
| Analyst dashboard | Static HTML/CSS/JavaScript | File upload, result display, evidence, and batch summary |
| Analysis API | FastAPI | Format routing, vector execution, normalized JSON result |
| Model pipeline | PyTorch / Torchvision ResNet-50 | PE-family classification and Grad-CAM |
| Edge extension | Manifest V3 | Supported Gmail/WhatsApp attachment interception and review UI |
| API hosting | Hugging Face Spaces | FastAPI app mounted through the Space launcher |
| Dashboard hosting | Vercel | Static dashboard and privacy page |

## How to read the output

- HIGH / CRITICAL: a high-risk configured signal was found; keep the file held.
- MEDIUM: a heuristic or family-match signal needs review.
- UNKNOWN: evidence is insufficient; it is not a benign verdict.
- LOW: no configured indicator was raised in the inspected content; this is not a guarantee of safety.

The browser's automatic-release decision additionally requires an explicit eligibility flag, a complete inspection, low risk, and no extension mismatch. Manual unverified download options are narrow, per-file user overrides, not a clean verdict.

## Scope boundaries

Threat Lens performs static triage. It does not execute samples, dynamically detonate malware, provide OS-level quarantine, isolate hosts, or guarantee complete interception of every browser download. Detection accuracy and false-positive rates have not been established by the synthetic demo fixtures.
