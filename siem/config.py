from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
RULES_DIR = BASE_DIR / "rules"
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

DB_PATH = DATA_DIR / "siem.db"
DEFAULT_RULES = RULES_DIR / "default_rules.yaml"

HOST = "127.0.0.1"
PORT = 8080

# How many failed logins from one IP trigger a brute-force alert
BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW_SECONDS = 300
