import logging
import sys
import os
# Настройка логгера
def setup_logger(name):
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)

    # Формат логов: время - имя - уровень - сообщение
    formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')

    # Создаем папку logs если её нет
    logs_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'logs')
    os.makedirs(logs_dir, exist_ok=True)

    # Логи в файл в папке logs
    file_handler = logging.FileHandler(os.path.join(logs_dir, 'virustotal.log'), encoding='utf-8')
    file_handler.setFormatter(formatter)

    # Логи в консоль
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger

# Создаём логгер для всего проекта
logger = setup_logger('VirusTotal')