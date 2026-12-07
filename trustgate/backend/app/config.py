from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
SNAPSHOT_FILE = DATA_DIR / "snapshots.json"
PROBE_DIR = Path(os.getenv("DATA_PROBE_DIR", str(BASE_DIR.parent.parent / "data_probe")))
FRONTEND_DIR = Path(os.getenv("FRONTEND_DIR", str(BASE_DIR.parent / "frontend")))

HZDATA_BASE_URL = os.getenv("HZDATA_BASE_URL", "https://hzdata.coze.site").rstrip("/")
DATA_MODE = os.getenv("DATA_MODE", "hybrid")  # hybrid | snapshot | live

LLM_API_KEY = os.getenv("LLM_API_KEY", "").strip()
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
LLM_MODEL = os.getenv("LLM_MODEL", "gpt-4o-mini").strip()

PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")
