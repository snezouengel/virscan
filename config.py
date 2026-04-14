import os

from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
if not API_KEY:
    raise ValueError(
        "Переменная окружения VIRUSTOTAL_API_KEY не установлена. "
        "Создайте файл .env и укажите ключ: VIRUSTOTAL_API_KEY=your_key"
    )

BASE_URL = "https://www.virustotal.com/api/v3"

ENDPOINTS = {
    "files": f"{BASE_URL}/files",
    "urls": f"{BASE_URL}/urls",
    "analyses": f"{BASE_URL}/analyses",
    "domains": f"{BASE_URL}/domains",
    "ips": f"{BASE_URL}/ip_addresses",
}

HEADERS = {
    "x-apikey": API_KEY,
    "Accept": "application/json",
}

RATE_LIMIT_PER_MINUTE = 4
RATE_LIMIT_PER_DAY = 500
MAX_FILE_SIZE_DIRECT = 32 * 1024 * 1024
MAX_FILE_SIZE_UPLOAD_URL = 650 * 1024 * 1024

REQUEST_DELAY = 15

HTTP_TIMEOUT = 30

ANALYSIS_POLL_INTERVAL = 15
ANALYSIS_MAX_WAIT = 120

LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "virustotal.log")

VERDICT_CATEGORIES = [
    "malicious",
    "suspicious",
    "harmless",
    "undetected",
    "timeout",
    "unrated",
    "confirmed-timeout",
    "failure",
    "type-unsupported",
]
