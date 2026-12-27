# Architecture

## System view

~~~mermaid
flowchart TB
    subgraph Browser["User surfaces"]
      G["Gmail attachment flow"]
      W["WhatsApp Web attachment flow"]
      D["Analyst dashboard"]
    end
    subgraph Edge["Edge Manifest V3 extension"]
      I["injector.js - main-world hooks"]
      C["content.js - review panel + site workflow"]
      P["policy.js - fail-closed decision"]
      M["media-inspector.js - local raster checks"]
      X["inspection.js - magic bytes, PDF scan, sender checks"]
      CF["config.js - URLs and version"]
      B["background.js - service worker + download gate"]
    end
    subgraph API["FastAPI backend"]
      R["modules/router.py - magic bytes + extension check"]
      A["Vector A - PE projection + ResNet-50 + Grad-CAM + pe_inspector"]
      V["Vector B - entropy + LSB"]
      F["Vector C - PDF visible + decompressed tokens"]
      RP["modules/briefing.py - release policy + briefing"]
      CFG["modules/config.py + VERSION"]
    end
    G --> I
    W --> I
    I --> C
    C <--> B
    B --> X
    B --> M
    B -->|PE inference or supported fallback| R
    D -->|multipart upload| R
    R --> A
    R --> V
    R --> F
    A --> RP
    V --> RP
    F --> RP
    RP --> B
    B --> P
    P --> C
~~~

The diagram shows the major paths, not every browser-specific event or fallback. The extension can inspect supported raster images locally with `createImageBitmap` and `OffscreenCanvas`; PE-family inference uses the hosted ResNet-50 backend. PDF checks in the extension are bounded visible-byte heuristics. Dashboard uploads use the FastAPI endpoints.

## Components

### Web dashboard — index.html + assets/

The static analyst interface provides file upload, a result panel, evidence visualizations, and batch results. Styles live in `assets/app.css` and behavior in `assets/app.js`; the page has no inline event handlers. The production static site is deployed separately from the API.

### API — main.py

The FastAPI application exposes `/health`, `/docs`, `/api/analyze`, `/api/analyze/batch`, and `/api/report`. It applies upload-size and batch limits, optional API-key and rate-limit checks, request-ID logging, content-based routing, and vector-specific JSON responses. The model loads lazily on the first PE request, so the app and tests can start without PyTorch.

The Hugging Face Space launcher is `app.py`, which mounts the FastAPI app into a minimal Gradio interface.

### Config and version — VERSION, modules/config.py

`VERSION` is the single version source. `modules/config.py` reads it and holds limits, allowed origins, model paths, and environment-driven API controls. CI verifies that `extension/manifest.json`, `extension/config.js`, and `modules/config.py` agree with `VERSION`.

### Format router — modules/router.py

Recognizes supported PDF, PNG, JPEG, GIF, BMP, WebP, and valid PE signatures. It also compares known filename suffixes against detected content type to flag extension mismatch.

### Vector A — PE pipeline

`modules/converter.py` projects the first 256 KiB of ordered bytes into a 256-pixel-wide grayscale byte image, then resizes it to the classifier input size. `modules/classifier.py` loads the ResNet-50 checkpoint and maps its output to one of 25 configured family labels. `modules/explainability.py` computes Grad-CAM attribution over the final residual stage. `modules/pe_inspector.py` parses section entropy, imports, packer hints, and Authenticode presence.

The top softmax score is not calibrated malware probability. It is treated as a family-match triage signal.

### Vector B — raster pipeline

`modules/media_inspector.py` decodes the image, calculates grayscale Shannon entropy, samples up to 2,048 red-channel LSBs, and returns a preview. The Edge extension has a browser-side counterpart in `extension/media-inspector.js`.

### Vector C — PDF pipeline

`modules/pdf_scanner.py` and `extension/inspection.js` search bounded visible bytes and Flate-decompressed streams for selected tokens. The Python scanner also walks PDF objects with `pypdf` when the file parses cleanly. Neither is a full structural PDF parser. Encrypted or unsupported filters can evade these checks.

### Briefing and release policy — modules/briefing.py

`generate_briefing` builds the rule-based `ai_analysis` text. `apply_release_policy` applies the spoofing escalation and the narrow automatic-release rule (complete low-risk media only).

### Browser extension

| File | Responsibility |
| --- | --- |
| manifest.json | Manifest V3 version, host access, permissions, and content-script registration |
| config.js | Backend URL, console URL, and manifest version |
| injector.js | Main-world hooks for supported site attachment flows |
| content.js | Shadow-DOM review panel, Gmail/WhatsApp workflows, user actions |
| background.js | Service worker, content inspection, download gate, sender checks, short-lived approvals |
| inspection.js | Pure helpers: magic bytes, PDF scan, URL/filename validation, base64, hashing |
| policy.js | Shared automatic-release eligibility and image-override policy |
| media-inspector.js | Local pixel entropy and bounded LSB sampling |

The extension is designed for supported Gmail and WhatsApp Web flows; site DOM changes and delivery paths can affect coverage.

## Data flow

1. A supported file or attachment is observed.
2. The system reads file content and checks its signature; the extension suffix is checked separately.
3. The content is routed to the corresponding inspection vector.
4. Vector evidence, inspection coverage, `sha256`, risk label, and recommended action are assembled.
5. The extension policy determines whether a complete, low-risk result is eligible for automatic release.
6. Ambiguous or unsupported results remain held. Narrow, explicit user-confirmed unverified download options are available only for eligible non-critical PDF and medium-risk raster cases.

## Hosting map

| Service | What runs there |
| --- | --- |
| Vercel | Static index.html dashboard, assets, and privacy.html |
| Hugging Face Spaces | app.py launcher + FastAPI app in main.py, model and modules |
| Microsoft Edge Add-ons | Separately certified extension package |

A Vercel deployment does not deploy the Hugging Face backend, and a source-branch update does not publish an Edge Store update.
