import base64
import hashlib
import logging
import os
import re
import sys
import time

#  Импорт сторонних библиотек
import requests

#  Импорт локальных модулей
import config
from models import AnalysisResult, FileReport, ScanStats, URLReport

#  Настройка логирования
# Логи пишутся в файл и выводятся в консоль
os.makedirs(config.LOG_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler(config.LOG_FILE, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger(__name__)


# Пользовательские исключения

class VirusTotalAPIError(Exception):
    # Базовое исключение для ошибок API
    pass


class RateLimitExceededError(VirusTotalAPIError):
    # Превышен лимит запросов
    pass


#  Вспомогательные функции

# Кодирует URL в base64url формат для VirusTotal API
def base64_url_encode(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").strip("=")


# Вычисляет SHA-256 хеш файла
def calculate_sha256(file_path: str) -> str:
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256_hash.update(chunk)
    return sha256_hash.hexdigest()


# Парсит словарь статистики из ответа API
def parse_stats(stats_dict: dict) -> ScanStats:
    return ScanStats(
        malicious=stats_dict.get("malicious", 0),
        suspicious=stats_dict.get("suspicious", 0),
        harmless=stats_dict.get("harmless", 0),
        undetected=stats_dict.get("undetected", 0),
        timeout=stats_dict.get("timeout", 0),
        unrated=stats_dict.get("unrated", 0),
        confirmed_timeout=stats_dict.get("confirmed-timeout", 0),
        failure=stats_dict.get("failure", 0),
        type_unsupported=stats_dict.get("type-unsupported", 0),
    )


# Извлекает список антивирусов, определивших угрозу
def get_flagged_engines(results: dict) -> list[str]:
    flagged = []
    for engine_name, engine_result in results.items():
        category = engine_result.get("category", "")
        if category == "malicious":
            flagged.append(engine_name)
    return sorted(flagged)


# Основной класс сканера

class VirusTotalScanner:

    # Инициализация сканера с API-ключом
    def __init__(self, api_key: str = None):
        self.api_key = api_key or config.API_KEY
        if not self.api_key:
            raise VirusTotalAPIError("API-ключ VirusTotal не указан")

        # Настройка заголовков для запросов
        self.headers = {
            "x-apikey": self.api_key,
            "Accept": "application/json",
        }
        # Создание HTTP-сессии с таймаутом
        self.session = requests.Session()
        self.session.headers.update(self.headers)
        self.session.timeout = config.HTTP_TIMEOUT

    # Выполняет HTTP-запрос с обработкой ошибок
    def _make_request(
        self, method: str, url: str, **kwargs
    ) -> requests.Response:
        try:
            response = self.session.request(method, url, **kwargs)
        except requests.exceptions.ConnectionError as e:
            logger.error("Ошибка подключения к VirusTotal: %s", e)
            raise VirusTotalAPIError(f"Ошибка подключения: {e}") from e
        except requests.exceptions.Timeout as e:
            logger.error("Превышено время ожидания: %s", e)
            raise VirusTotalAPIError(f"Timeout: {e}") from e
        except requests.exceptions.RequestException as e:
            logger.error("Ошибка HTTP-запроса: %s", e)
            raise VirusTotalAPIError(f"HTTP Error: {e}") from e

        # Обработка HTTP-статусов
        if response.status_code == 429:
            logger.warning("Превышен лимит запросов (429)")
            raise RateLimitExceededError("Превышен лимит запросов VirusTotal")

        if response.status_code == 401:
            logger.error("Неверный API-ключ")
            raise VirusTotalAPIError("Неверный API-ключ VirusTotal")

        if response.status_code == 403:
            logger.error("Доступ запрещён. Проверьте API-ключ.")
            raise VirusTotalAPIError("Доступ запрещён (403)")

        if response.status_code >= 500:
            logger.error("Ошибка сервера VirusTotal: %d", response.status_code)
            raise VirusTotalAPIError(
                f"Ошибка сервера VirusTotal: {response.status_code}"
            )

        return response

    # Получает отчёт о файле по SHA-256 хешу
    def get_file_report(self, sha256: str) -> FileReport | None:
        logger.info("Шаг 1: Проверяем файл по хешу: %s...", sha256[:16])
        url = f"{config.ENDPOINTS['files']}/{sha256}"

        response = self._make_request("GET", url)

        # Файл не найден в базе
        if response.status_code == 404:
            logger.info("Файл не найден в базе VirusTotal")
            return None

        response.raise_for_status()
        data = response.json()
        attributes = data.get("data", {}).get("attributes", {})

        # Извлечение результатов и статистики
        last_analysis_results = attributes.get("last_analysis_results", {})
        stats_dict = attributes.get("last_analysis_stats", {})

        # Формирование отчёта
        report = FileReport(
            sha256=sha256,
            sha1=attributes.get("sha1", ""),
            md5=attributes.get("md5", ""),
            file_name=attributes.get("meaningful_name", ""),
            file_size=attributes.get("size", 0),
            stats=parse_stats(stats_dict),
            last_analysis_date=attributes.get("last_analysis_date", 0),
            permalink=data.get("data", {}).get("links", {}).get("self", ""),
            flagged_engines=get_flagged_engines(last_analysis_results),
        )

        logger.info("Отчёт получен: %s", report.stats.detection_ratio)
        return report

    # Загружает файл на VirusTotal для анализа
    def upload_file(self, file_path: str) -> str:
        file_size = os.path.getsize(file_path)
        logger.info("Загружаем файл (%.2f МБ) на анализ...", file_size / 1024 / 1024)

        with open(file_path, "rb") as f:
            files = {"file": (os.path.basename(file_path), f)}
            response = self._make_request("POST", config.ENDPOINTS["files"], files=files)

        response.raise_for_status()
        data = response.json()
        analysis_id = data["data"]["id"]
        logger.info("Файл загружен. Analysis ID: %s", analysis_id)
        return analysis_id

    # Ожидает завершения анализа
    def wait_for_analysis(self, analysis_id: str) -> AnalysisResult:
        logger.info("Ожидаем завершения анализа...")
        start_time = time.time()

        # Цикл опроса статуса анализа
        while time.time() - start_time < config.ANALYSIS_MAX_WAIT:
            url = f"{config.ENDPOINTS['analyses']}/{analysis_id}"
            response = self._make_request("GET", url)
            response.raise_for_status()

            data = response.json()
            attributes = data.get("data", {}).get("attributes", {})
            status = attributes.get("status", "unknown")

            # Анализ завершён
            if status == "completed":
                stats_dict = attributes.get("stats", {})
                results = attributes.get("results", {})
                return AnalysisResult(
                    analysis_id=analysis_id,
                    status=status,
                    stats=parse_stats(stats_dict),
                    flagged_engines=get_flagged_engines(results),
                )

            logger.info("Статус анализа: %s (ждем %d сек)...", status, config.ANALYSIS_POLL_INTERVAL)
            time.sleep(config.ANALYSIS_POLL_INTERVAL)

        # Превышено время ожидания
        logger.warning("Превышено время ожидания анализа")
        return AnalysisResult(
            analysis_id=analysis_id,
            status="timeout",
        )

    # Полная проверка файла: хеш -> отчёт -> загрузка
    def scan_file(self, file_path: str) -> FileReport:
        # Проверка существования файла
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Файл не найден: {file_path}")

        # Проверка размера файла
        file_size = os.path.getsize(file_path)
        if file_size > config.MAX_FILE_SIZE_DIRECT:
            raise ValueError(
                f"Файл слишком большой ({file_size / 1024 / 1024:.2f} МБ). "
                f"Максимальный размер для бесплатного тарифа: "
                f"{config.MAX_FILE_SIZE_DIRECT / 1024 / 1024} МБ"
            )

        # Шаг 1: Вычисляем хеш
        sha256 = calculate_sha256(file_path)
        logger.info("Шаг 1: Вычисляем SHA-256 файла: %s", sha256[:16])

        # Шаг 2: Проверяем отчёт
        report = self.get_file_report(sha256)

        if report:
            logger.info("Файл уже известен VirusTotal")
            return report

        # Шаг 3: Загружаем файл
        logger.info("Файл не найден — загружаем для анализа")
        analysis_id = self.upload_file(file_path)

        # Шаг 4: Ждём результат
        analysis_result = self.wait_for_analysis(analysis_id)

        return FileReport(
            sha256=sha256,
            stats=analysis_result.stats,
            flagged_engines=analysis_result.flagged_engines,
        )

    # Проверяет URL-адрес на VirusTotal
    def scan_url(self, url: str) -> URLReport:
        # Добавляем протокол, если отсутствует
        if not re.match(r"^https?://", url):
            url = "https://" + url

        logger.info("Проверяем URL: %s", url)

        # Кодируем URL для API
        encoded_url = base64_url_encode(url)

        # Сначала проверяем, есть ли отчёт
        report_url = f"{config.ENDPOINTS['urls']}/{encoded_url}"
        response = self._make_request("GET", report_url)

        # Отчёт уже есть в базе
        if response.status_code == 200:
            data = response.json()
            attributes = data.get("data", {}).get("attributes", {})
            stats_dict = attributes.get("last_analysis_stats", {})
            results = attributes.get("last_analysis_results", {})
            categories = attributes.get("categories", {})

            report = URLReport(
                url=url,
                id=data.get("data", {}).get("id", ""),
                stats=parse_stats(stats_dict),
                categories=categories,
                last_analysis_date=attributes.get("last_analysis_date", 0),
                permalink=data.get("data", {}).get("links", {}).get("self", ""),
                flagged_engines=get_flagged_engines(results),
                times_submitted=attributes.get("times_submitted", 0),
            )
            logger.info("URL уже известен: %s", report.stats.detection_ratio)
            return report

        # Отправляем URL на новый анализ
        logger.info("URL не найден — отправляем на анализ")
        scan_data = {"url": url}
        response = self._make_request("POST", config.ENDPOINTS["urls"], data=scan_data)
        response.raise_for_status()

        scan_data_response = response.json()
        analysis_id = scan_data_response["data"]["id"]
        logger.info("URL отправлен. Analysis ID: %s", analysis_id)

        # Ждём результат
        time.sleep(config.ANALYSIS_POLL_INTERVAL)
        analysis_result = self.wait_for_analysis(analysis_id)

        return URLReport(
            url=url,
            id=analysis_id,
            stats=analysis_result.stats,
            flagged_engines=analysis_result.flagged_engines,
        )

    # Проверяет файл по SHA-256 хешу
    def scan_hash(self, sha256: str) -> FileReport | None:
        # Валидация хеша
        sha256 = sha256.strip().lower()
        if not re.match(r"^[a-f0-9]{64}$", sha256):
            raise ValueError("Неверный формат SHA-256 хеша (должно быть 64 hex символа)")

        return self.get_file_report(sha256)

    # Выводит отчёт в консоль
    def print_report(self, report: FileReport | URLReport) -> None:
        print("\nРезультаты анализа VirusTotal")

        # Вывод информации о файле или URL
        if isinstance(report, FileReport):
            print(f"Файл:      {report.file_name or 'N/A'}")
            print(f"SHA-256:   {report.sha256}")
            print(f"Размер:    {report.file_size / 1024:.2f} КБ")
        elif isinstance(report, URLReport):
            print(f"URL:       {report.url}")
            if report.categories:
                cats = ", ".join(str(v) for v in report.categories.values())
                print(f"Категория: {cats}")

        # Вывод уровня риска и обнаружений
        print(f"Уровень риска: {report.risk_level}")
        print(f"Обнаружений:   {report.stats.detection_ratio}")

        # Вывод статистики на русском
        print("Статистика:")
        print(f"  Вредоносные:    {report.stats.malicious}")
        print(f"  Подозрительные: {report.stats.suspicious}")
        print(f"  Безопасные:     {report.stats.harmless}")
        print(f"  Не определено:  {report.stats.undetected}")

        # Вывод списка обнаруживших антивирусов
        if report.flagged_engines:
            print(f"Обнаружили угрону ({len(report.flagged_engines)}):")
            for engine in report.flagged_engines[:10]:
                print(f"  - {engine}")
            if len(report.flagged_engines) > 10:
                print(f"  ... и ещё {len(report.flagged_engines) - 10}")

        print()

    # Закрывает HTTP-сессию
    def close(self):
        self.session.close()


# Вспомогательные функции модуля

# Определяет тип отчёта
def format_report_type(report: FileReport | URLReport) -> str:
    if isinstance(report, FileReport):
        return "FILE"
    elif isinstance(report, URLReport):
        return "URL"
    return "UNKNOWN"
