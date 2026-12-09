"""Central settings. Override any of these with environment variables."""
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = Path(os.getenv("TRAINGUI_HOME", ROOT / "gui_data"))
DATASETS = HOME / "datasets"
BUNDLES = HOME / "bundles"          # multi-file datasets: lists of files, never copies
RUNS = HOME / "runs"
REGISTRY = HOME / "registry.json"

MODE = os.getenv("TRAINGUI_MODE", "capstone")
if MODE not in ("demo", "capstone"):
    raise ValueError("TRAINGUI_MODE must be 'demo' or 'capstone'")

PROJECT_ROOT = ROOT.parent.parent
# Where the *live* model is copied when an admin clicks "Promote".
# Point this at the folder your detection pipeline loads models from (e.g. <repo>/models).
DEFAULT_PRODUCTION = PROJECT_ROOT / "models" if MODE == "capstone" else HOME / "production"
PRODUCTION = Path(os.getenv("PRODUCTION_DIR", DEFAULT_PRODUCTION))

LABEL_COL = os.getenv("LABEL_COLUMN", "label")
MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "0"))   # 0 = no limit; set e.g. MAX_UPLOAD_MB=500 to cap uploads
# Large CSVs are checked on their first rows only, so "Upload and check" stays fast and light on memory.
VALIDATE_SAMPLE_ROWS = int(os.getenv("VALIDATE_SAMPLE_ROWS", "200000"))
# Training administration has no built-in credential, including in demo mode.
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")


def admin_token_configured():
    """Keep missing and widely documented placeholder credentials disabled."""
    return bool(ADMIN_TOKEN) and ADMIN_TOKEN == ADMIN_TOKEN.strip() and ADMIN_TOKEN.casefold() not in {"admin", "change-me"}


# Opt-in for deployments behind the SOC gateway. Use the same access-token hashes
# that the gateway checks at login; plaintext token copies are not required.
ALLOW_ANALYST_TOKENS = os.getenv("TRAINING_ALLOW_ANALYST_TOKENS", "").strip().lower() in {"1", "true", "yes", "on"}
GATEWAY_CREDENTIALS_FILE = Path(os.getenv(
    "GATEWAY_CREDENTIALS_FILE", ROOT.parent / "data" / "gateway-password-credentials.json"))


def _analyst_token_hashes():
    """Read the gateway's current token hashes so credential rotation takes effect immediately."""
    if not ALLOW_ANALYST_TOKENS:
        return []
    try:
        records = json.loads(GATEWAY_CREDENTIALS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(records, list):
        return []
    return [bytes.fromhex(record["token_sha256"])
            for record in records
            if isinstance(record, dict)
            and isinstance(record.get("token_sha256"), str)
            and len(record["token_sha256"]) == 64
            and all(c in "0123456789abcdefABCDEF" for c in record["token_sha256"])]


def admin_access_enabled():
    """True when the training admin API will accept any token at all."""
    return admin_token_configured() or bool(_analyst_token_hashes())


def verify_admin_token(token):
    """Accept the configured ADMIN_TOKEN, or (when opted in) any analyst's access token."""
    if not token:
        return False
    if admin_token_configured() and hmac.compare_digest(token, ADMIN_TOKEN):
        return True
    if len(token) < 32 or len(token) > 256:
        return False
    digest = hashlib.sha256(token.encode("utf-8")).digest()
    return any(hmac.compare_digest(digest, expected) for expected in _analyst_token_hashes())

# Directory the training command runs in (set to your Capstone repo for real training).
DEFAULT_PROJECT_DIR = PROJECT_ROOT if MODE == "capstone" else ROOT
PROJECT_DIR = Path(os.getenv("PROJECT_DIR", DEFAULT_PROJECT_DIR))
# The command that trains. It receives these environment variables:
#   RUN_DIR       folder for this run: write metrics.json and model/ here
#   DATASET_PATH  the chosen CSV
#   TRAIN_PATH    "A", "B" or "both"
#   PARAMS_JSON   JSON string with the admin's parameters
#   LABEL_COLUMN  name of the label column
DEFAULT_TRAIN_COMMAND = (
    f'"{sys.executable}" -m adapters.capstone_train'
    if MODE == "capstone"
    else f'"{sys.executable}" -m core.demo_trainer'
)
TRAIN_COMMAND = os.getenv("TRAIN_COMMAND", DEFAULT_TRAIN_COMMAND)
# Pre-aggregated, labelled feature tables (e.g. DNSTunnel2026) use their own trainer.
FEATURE_TRAIN_COMMAND = os.getenv("FEATURE_TRAIN_COMMAND", f'"{sys.executable}" -m adapters.feature_table_train')

for _d in (DATASETS, BUNDLES, RUNS, PRODUCTION.parent):
    _d.mkdir(parents=True, exist_ok=True)

REQUIRE_LABEL = MODE == "demo"   # Capstone labels unlabeled data itself (manifest, then heuristics)
UPLOAD_EXTS = {".csv"} if MODE == "demo" else {".csv", ".json", ".log", ".pcap", ".pcapng"}
DEFAULT_DATASET = "project-default"   # capstone mode: let the script scan <PROJECT_DIR>/data/raw
