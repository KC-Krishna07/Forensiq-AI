from pathlib import Path
import os


def _load_backend_env() -> None:
    env_file = Path(__file__).resolve().parents[1] / ".env"
    if not env_file.is_file():
        return
    for line in env_file.read_text(encoding="utf-8-sig").splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        if entry.startswith("export "):
            entry = entry[7:].lstrip()
        if "=" not in entry:
            continue
        name, value = entry.split("=", 1)
        name = name.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        if name:
            os.environ.setdefault(name, value)


_load_backend_env()

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.getenv("FORENSIQ_DATA_DIR", ROOT / "data"))
UPLOAD_DIR = DATA_DIR / "evidence"
DB_PATH = DATA_DIR / "forensiq.db"
INDEX_DIR = DATA_DIR / "index"
REPORT_DIR = DATA_DIR / "reports"
for directory in (DATA_DIR, UPLOAD_DIR, INDEX_DIR, REPORT_DIR):
    directory.mkdir(parents=True, exist_ok=True)

CHUNK_SIZE = int(os.getenv("FORENSIQ_CHUNK_SIZE", "1000"))
CHUNK_OVERLAP = int(os.getenv("FORENSIQ_CHUNK_OVERLAP", "150"))
if CHUNK_SIZE <= 0 or CHUNK_OVERLAP < 0 or CHUNK_OVERLAP >= CHUNK_SIZE:
    raise ValueError("FORENSIQ_CHUNK_SIZE must be positive and FORENSIQ_CHUNK_OVERLAP must be smaller.")

FAISS_CACHE_DIR = INDEX_DIR / "faiss"
FAISS_CACHE_DIR.mkdir(parents=True, exist_ok=True)
FAISS_INDEX_FILENAME = Path(
    os.getenv("FORENSIQ_FAISS_INDEX_FILENAME", "records.faiss")
).name
FAISS_METADATA_FILENAME = Path(
    os.getenv("FORENSIQ_FAISS_METADATA_FILENAME", "records_chunks.json")
).name
EMBEDDING_MODEL = os.getenv("FORENSIQ_EMBEDDING_MODEL", "sentence-transformers/all-MiniLM-L6-v2")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:1b")
MAX_UPLOAD_BYTES = int(os.getenv("FORENSIQ_MAX_UPLOAD_BYTES", str(100 * 1024 * 1024)))
SMTP_HOST = os.getenv("FORENSIQ_SMTP_HOST", "smtp.gmail.com").strip()
SMTP_PORT = int(os.getenv("FORENSIQ_SMTP_PORT", "587"))
SMTP_USER = os.getenv("FORENSIQ_SMTP_USER", "").strip()
SMTP_PASS = os.getenv("FORENSIQ_SMTP_PASS", "")
SMTP_FROM = os.getenv("FORENSIQ_SMTP_FROM", "").strip() or SMTP_USER
DEV_SHOW_OTP = os.getenv("FORENSIQ_DEV_SHOW_OTP", "0").strip() == "1"


def smtp_settings() -> tuple[str, int, str, str, str]:
    user = os.getenv("FORENSIQ_SMTP_USER", SMTP_USER).strip()
    port_text = os.getenv("FORENSIQ_SMTP_PORT", str(SMTP_PORT)).strip()
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError("FORENSIQ_SMTP_PORT must be a valid TCP port.") from exc
    return (
        os.getenv("FORENSIQ_SMTP_HOST", SMTP_HOST).strip(),
        port,
        user,
        os.getenv("FORENSIQ_SMTP_PASS", SMTP_PASS),
        os.getenv("FORENSIQ_SMTP_FROM", "").strip() or user or SMTP_FROM,
    )


def dev_otp_enabled() -> bool:
    return os.getenv(
        "FORENSIQ_DEV_SHOW_OTP",
        "1" if DEV_SHOW_OTP else "0",
    ).strip() == "1"
