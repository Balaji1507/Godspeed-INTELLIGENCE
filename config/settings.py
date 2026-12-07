"""Application-wide settings."""

from pathlib import Path


PROJECT_NAME = "MASTER OSINT"
PROJECT_ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = PROJECT_ROOT / "evidence"
OUTPUT_DIR = PROJECT_ROOT / "output"
DATABASE_PATH = PROJECT_ROOT / "database" / "master_osint.db"
PASSIVE_ONLY = True
