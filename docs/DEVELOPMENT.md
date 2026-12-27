# Development & testing

## Toolchain

- Python 3.11 (the CI workflow version).
- Node.js 20 (extension tests and JavaScript syntax).
- Git.
- The model class mapping in `models/class_names.json`; the checkpoint `models/resnet50_malware_model.pth` is supplied separately and is not tracked in Git.

Runtime dependencies are pinned in `requirements.txt`. Development tools are pinned in `requirements-dev.txt`. CI installs the core runtime and test packages and runs an import smoke test for the FastAPI app; PE inference tests use a fake classifier so CI does not need to download PyTorch.

## Local setup

    git clone https://github.com/godly-raam/Threat-Lens.git
    cd Threat-Lens
    python -m venv .venv

Activate:

    # Windows PowerShell
    .venv\Scripts\Activate.ps1

    # macOS / Linux
    source .venv/bin/activate

Install and run:

    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt
    uvicorn main:app --reload --port 8000

The API and static dashboard are available at http://127.0.0.1:8000; the API schema is at /docs.

## Generate test fixtures

    python create_test_samples.py

The generator writes synthetic fixtures to samples/generated/. They are safe demonstration inputs and not a real malware corpus.

## Run automated checks

Python lint and type checks:

    ruff check .
    mypy main.py modules scripts

Python tests (coverage):

    python -m pip install -r requirements-dev.txt
    python -m pytest -q --cov=modules --cov=main --cov-report=term-missing

Extension JavaScript syntax:

    for file in extension/*.js assets/app.js; do node --check "$file"; done

Node tests:

    node --test tests/extension-policy.test.cjs tests/extension-media-inspector.test.cjs tests/extension-inspection.test.cjs

The GitHub Actions quality workflow runs these checks and packages the Edge extension and backend update bundle. The version in artifact names is read from `VERSION`.

## Load the Edge extension

1. Open edge://extensions.
2. Enable Developer mode.
3. Choose Load unpacked.
4. Select the extension/ directory containing manifest.json.
5. Reload Gmail or WhatsApp Web.

After changing extension code, use the extension's Reload control and refresh the target site. A service-worker restart may also clear in-memory cache state.

## Project layout

| Path | Purpose |
| --- | --- |
| VERSION | Single source for backend and extension version |
| main.py | FastAPI app, routes, orchestration, request guards, report export |
| app.py | Hugging Face Spaces Gradio/FastAPI launcher |
| index.html, assets/ | Static analyst dashboard, CSS/JS, hero image |
| privacy.html | Data-handling notice |
| extension/ | Edge Manifest V3 source |
| modules/ | Config, router, PE projection, classifier, Grad-CAM, media, PDF, PE, briefing |
| models/ | ResNet-50 class labels; checkpoint supplied separately |
| samples/generated/ | Controlled synthetic demo files |
| scripts/ | Model evaluation script |
| tests/ | Python and Node tests |
| .github/workflows/ | CI, security, and release artifact workflows |

## Deployment surfaces

- Hugging Face Spaces runs the FastAPI app through app.py and the existing Space configuration.
- Vercel serves index.html, assets, and privacy.html.
- Microsoft Edge Add-ons certification/publication is separate from GitHub source updates.

Do not assume a GitHub merge updates all three services. Verify each deployment separately.
