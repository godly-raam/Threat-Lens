import os

from huggingface_hub import HfApi

HF_TOKEN = os.environ.get("HF_TOKEN", "")
REPO_ID = "teem5002/threat-detection-backend"

api = HfApi(token=HF_TOKEN)

print("[*] Uploading Threat Lens files to Hugging Face Space...")
api.upload_folder(
    folder_path=".",
    repo_id=REPO_ID,
    repo_type="space",
    ignore_patterns=[
        ".venv/*",
        "venv/*",
        "__pycache__/*",
        "*.pyc",
        "*.zip",
        "upload_to_hf.py",
        ".git/*",
        ".github/*",
        "tests/*",
        "samples/*",
        "evaluation-output/*",
        "Dockerfile*",
    ],
)
print("[+] Upload complete. Building Space now.")
