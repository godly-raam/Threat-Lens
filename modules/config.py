import os
from pathlib import Path

VERSION_FILE = Path(__file__).resolve().parent.parent / "VERSION"
APP_VERSION = VERSION_FILE.read_text(encoding="utf-8").strip()
APP_NAME = "Threat Lens"

BACKEND_URL = "https://teem5002-aegissoc-backend.hf.space"
DASHBOARD_URL = "https://aegis-soc-security.vercel.app"
ALLOWED_ORIGINS = [
    DASHBOARD_URL,
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]

MAX_IMAGE_PIXELS = 40_000_000
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_BATCH_FILES = 12
MAX_BATCH_TOTAL_BYTES = 40 * 1024 * 1024
MAX_CONCURRENT_ANALYSES = 2
CONFIDENCE_THRESHOLD = 0.70
MODEL_PATH = "models/resnet50_malware_model.pth"
CLASSES_PATH = "models/class_names.json"

API_KEY = os.environ.get("THREATLENS_API_KEY", "")
RATE_LIMIT_PER_MINUTE = int(os.environ.get("RATE_LIMIT_PER_MINUTE", "120"))
