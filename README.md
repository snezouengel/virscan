## Возможности
- Проверка файлов — загрузка и анализ файлов до 32 МБ
- Проверка URL — анализ URL-адресов на вредоносность
- Проверка по хешу — поиск отчёта по SHA-256 хешу
- Детальная статистика — результаты от 70+ антивирусов
- CLI + интерактивный режим — удобный интерфейс
- Логирование — все действия записываются в `logs/virustotal.log`
- Модульные тесты — разделены по функциональным областям
- Модульная архитектура — разделение логики и интерфейса

### Установка зависимостей

```bash
# Активируйте виртуальное окружение
cd virscan
venv\Scripts\activate

# Установите зависимости
pip install -r requirements.txt
```

### Запуск

#### CLI режим

```bash
# Проверить файл
python scanner.py --file /path/to/file.exe

# Проверить URL
python scanner.py --url https://example.com

# Проверить по хешу
python scanner.py --hash 44d88612fea8a8f36de82e1278abb02f...
```

#### Интерактивный режим

```bash
python scanner.py
```

---

## Структура проекта

```
virscan/
├── scanner.py          # CLI интерфейс
├── core.py             # Основная логика сканера
├── config.py           # Конфигурация API
├── models.py           # Модели данных (dataclass)
├── requirements.txt    # Зависимости
├── .env.example        # Пример настроек
├── .gitignore          # Игнорируемые файлы
├── logs/               # Папка для лог-файлов
│   └── virustotal.log  # Лог-файл
├── tests/              # Юнит-тесты
│   ├── __init__.py
│   ├── test_utils.py       # Тесты вспомогательных функций
│   ├── test_models.py      # Тесты моделей данных
│   └── test_scanner.py     # Тесты основного сканера
└── venv/               # Виртуальное окружение
```

### Модули

- **`scanner.py`** — точка входа приложения, содержит CLI интерфейс и интерактивный режим
- **`core.py`** — основная логика: класс `VirusTotalScanner`, работа с API, обработка ошибок
- **`config.py`** — конфигурация API, лимиты, эндпоинты, настройки логирования
- **`models.py`** — модели данных: `FileReport`, `URLReport`, `AnalysisResult`, `ScanStats`

---

## Тестирование

```bash
# Запустить все тесты
pytest tests/ -v

# Запустить тесты с подробным выводом
pytest tests/ -v --tb=short

# Запустить тесты по категориям
pytest tests/test_models.py -v   # Тесты моделей
pytest tests/test_utils.py -v    # Тесты утилит
pytest tests/test_scanner.py -v  # Тесты сканера
```



