# VirusTotal Scanner

Инструмент для проверки файлов и URL-адресов через API VirusTotal.

## Возможности

- Проверка файлов по SHA-256 хешу без загрузки
- Загрузка файлов для анализа (до 32 МБ напрямую, до 650 МБ через upload_url)
- Проверка URL-адресов на вредоносность
- Получение детальной статистики от 70+ антивирусных движков
- Автоматический обход ограничений API (rate limiting)
- Логирование всех операций в отдельную папку
- Консольный и интерактивный режимы работы

## Структура проекта

```
virus_total_scanner/
├── scanner.py              # Основной сканер с CLI
├── virus_total_api.py      # Обертка над VirusTotal API
├── logger_config.py        # Настройка логирования
├── requirements.txt        # Зависимости Python
├── .env                    # Файл с API ключом (не храните в git!)
├── .env.example            # Пример файла окружения
├── .gitignore              # Игнорируемые файлы
├── logs/                   # Папка с логами
│   └── virustotal.log
├── tests/                  # Тесты
│   ├── test_virus_total_api.py  # Тесты API
│   └── test_scanner.py          # Тесты сканера
└── README.md               # Документация
```

## Установка

### Установка зависимостей

```bash
pip install -r requirements.txt
```

Зависимости:
- `requests>=2.31.0` - HTTP-запросы к API
- `python-dotenv>=1.0.0` - загрузка переменных окружения из .env
- `pytest>=7.4.0` - запуск юнит-тестов

### Настройка API ключа

Создайте файл `.env` и добавьте ваш API ключ VirusTotal:

```
VIRUSTOTAL_API_KEY=ваш_api_ключ
```

Получить API ключ можно на [virustotal.com](https://www.virustotal.com/)

## Использование

### Режим командной строки

Проверка файла:

```bash
python scanner.py --file /path/to/file.exe
```

Проверка URL:

```bash
python scanner.py --url https://example.com
```

Проверка по SHA-256 хешу:

```bash
python scanner.py --hash abc123def456...
```

Интерактивный режим:

```bash
python scanner.py --interactive
```

Просмотр справки:

```bash
python scanner.py --help
```

## Тестирование

Запуск юнит-тестов:

```bash
python -m pytest tests/ -v
```

Запуск только тестов API:

```bash
python -m pytest tests/test_virus_total_api.py -v
```

Запуск только тестов сканера:

```bash
python -m pytest tests/test_scanner.py -v
```

Тесты проверяют:
- Кодирование в base64 для URL
- Парсинг статистики анализа
- Вычисление SHA-256 хеша файлов
- Работу с API VirusTotal (с моками)
- Функциональность сканера

## Логирование

Все операции записываются в файл `logs/virustotal.log`:

```
2024-01-15 10:30:45,123 - INFO - Сканер запущен
2024-01-15 10:30:45,124 - INFO - Проверка файла: C:\test\file.exe
2024-01-15 10:30:45,125 - INFO - Запрос GET files/abc123... - Ответ 200
2024-01-15 10:30:45,126 - INFO - Результат: {'malicious': 0, 'suspicious': 0, ...}
```

Логи хранятся в отдельной папке `logs/`, которая автоматически создается при запуске.