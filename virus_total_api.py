import os
import time
import hashlib
import base64
import requests
from dotenv import load_dotenv
from logger_config import logger

load_dotenv()

class VirusTotalAPI:
    def __init__(self):
        self.api_key = os.getenv('VIRUSTOTAL_API_KEY')
        if not self.api_key:
            raise ValueError('Нет API ключа! Создайте файл .env с VIRUSTOTAL_API_KEY=ваш_ключ')

        self.base_url = 'https://www.virustotal.com/api/v3'
        self.headers = {'x-apikey': self.api_key}
        self.max_file_size = 32 * 1024 * 1024
        self.max_upload_url_size = 650 * 1024 * 1024

        self.last_request_time = 0
        self.min_interval = 15

    def wait_if_needed(self):
        now = time.time()
        time_passed = now - self.last_request_time
        if time_passed < self.min_interval:
            wait = self.min_interval - time_passed
            logger.info(f'Ждём {wait:.1f} секунд (не более 4 запросов в минуту)...')
            time.sleep(wait)
        self.last_request_time = time.time()

    def request(self, method, endpoint, **kwargs):
        self.wait_if_needed()
        url = f'{self.base_url}/{endpoint}'

        try:
            response = requests.request(method, url, headers=self.headers, timeout=30, **kwargs)
            logger.info(f'Запрос {method} {endpoint} - Ответ {response.status_code}')

            if response.status_code == 200:
                return response.json()
            elif response.status_code == 404:
                return None
            elif response.status_code == 429:
                logger.error('Превышен лимит запросов к API (429 QuotaExceeded)')
                raise Exception('Превышен лимит запросов к API. Подождите и попробуйте снова.')
            elif response.status_code == 400:
                logger.error(f'Ошибка запроса (400): {response.text}')
                raise Exception(f'Ошибка запроса: {response.text}')
            elif response.status_code == 403:
                logger.error('Ошибка авторизации (403 Forbidden). Проверьте API ключ.')
                raise Exception('Ошибка авторизации. Проверьте API ключ.')
            else:
                logger.error(f'HTTP ошибка {response.status_code}: {response.text}')
                response.raise_for_status()
        except requests.exceptions.ConnectionError as e:
            logger.error(f'Ошибка сетевого соединения: {e}')
            raise Exception(f'Ошибка сетевого соединения: {e}')
        except requests.exceptions.Timeout as e:
            logger.error(f'Превышено время ожидания: {e}')
            raise Exception(f'Превышено время ожидания: {e}')
        except requests.exceptions.InvalidURL as e:
            logger.error(f'Некорректный URL: {e}')
            raise Exception(f'Некорректный URL: {e}')
        except Exception as e:
            logger.error(f'Ошибка запроса: {e}')
            raise

        return None

    def get_sha256(self, filepath):
        try:
            sha256 = hashlib.sha256()
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except FileNotFoundError:
            logger.error(f'Файл не найден: {filepath}')
            return None
        except Exception as e:
            logger.error(f'Ошибка при вычислении хеша: {e}')
            return None

    def get_file_report(self, file_hash):
        return self.request('GET', f'files/{file_hash}')

    def upload_file(self, filepath):
        size = os.path.getsize(filepath)
        if size > self.max_file_size:
            raise Exception(f'Файл {size/1024/1024:.1f} МБ > 32 МБ. Слишком большой!')

        logger.info(f'Загрузка файла: {filepath}')
        self.wait_if_needed()

        url = f'{self.base_url}/files'
        headers = {'x-apikey': self.api_key}

        with open(filepath, 'rb') as f:
            response = requests.post(url, headers=headers, files={'file': f})

        if response.status_code == 200:
            return response.json().get('data', {}).get('id')
        else:
            raise Exception(f'Ошибка загрузки: {response.status_code}')

    def get_upload_url(self):
        result = self.request('GET', 'files/upload_url')
        if result:
            return result.get('data')
        return None

    def upload_large_file(self, filepath):
        size = os.path.getsize(filepath)
        if size > self.max_upload_url_size:
            raise Exception(f'Файл {size/1024/1024:.1f} МБ > 650 МБ. Слишком большой!')

        logger.info(f'Получение ссылки для загрузки большого файла...')
        upload_url = self.get_upload_url()
        if not upload_url:
            raise Exception('Не удалось получить ссылку для загрузки большого файла')

        logger.info(f'Загрузка большого файла: {filepath}')
        self.wait_if_needed()

        headers = {'x-apikey': self.api_key}

        with open(filepath, 'rb') as f:
            response = requests.post(upload_url, headers=headers, files={'file': f}, timeout=120)

        if response.status_code == 200:
            return response.json().get('data', {}).get('id')
        else:
            raise Exception(f'Ошибка загрузки большого файла: {response.status_code} - {response.text}')

    def get_analysis(self, analysis_id):
        return self.request('GET', f'analyses/{analysis_id}')

    def wait_analysis(self, analysis_id, max_wait=120):
        wait_time = 15
        total_waited = 0

        while total_waited < max_wait:
            time.sleep(wait_time)
            total_waited += wait_time

            result = self.get_analysis(analysis_id)
            if result:
                status = result.get('data', {}).get('attributes', {}).get('status')
                logger.info(f'Статус анализа: {status}')

                if status == 'completed':
                    return result
                elif status == 'failed':
                    return None

            wait_time = min(wait_time + 5, 30)

        return None

    def scan_url(self, url):
        self.wait_if_needed()
        url_endpoint = f'{self.base_url}/urls'

        try:
            response = requests.post(url_endpoint, headers=self.headers, data={'url': url}, timeout=30)
            logger.info(f'Запрос POST urls - Ответ {response.status_code}')

            if response.status_code == 200:
                return response.json()
            elif response.status_code == 404:
                return None
            elif response.status_code == 429:
                logger.error('Превышен лимит запросов к API (429 QuotaExceeded)')
                raise Exception('Превышен лимит запросов к API. Подождите и попробуйте снова.')
            elif response.status_code == 400:
                logger.error(f'Ошибка запроса (400): {response.text}')
                raise Exception(f'Ошибка запроса: {response.text}')
            elif response.status_code == 403:
                logger.error('Ошибка авторизации (403 Forbidden). Проверьте API ключ.')
                raise Exception('Ошибка авторизации. Проверьте API ключ.')
            else:
                logger.error(f'HTTP ошибка {response.status_code}: {response.text}')
                response.raise_for_status()
        except requests.exceptions.ConnectionError as e:
            logger.error(f'Ошибка сетевого соединения: {e}')
            raise Exception(f'Ошибка сетевого соединения: {e}')
        except requests.exceptions.Timeout as e:
            logger.error(f'Превышено время ожидания: {e}')
            raise Exception(f'Превышено время ожидания: {e}')
        except Exception as e:
            logger.error(f'Ошибка запроса: {e}')
            raise

        return None

    def get_url_report(self, url):
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip('=')
        return self.request('GET', f'urls/{url_id}')

    @staticmethod
    def encode_base64(text):
        return base64.urlsafe_b64encode(text.encode()).decode().strip('=')

    @staticmethod
    def parse_stats(stats):
        return {
            'malicious': stats.get('malicious', 0),
            'suspicious': stats.get('suspicious', 0),
            'harmless': stats.get('harmless', 0),
            'undetected': stats.get('undetected', 0)
        }

    def get_detections(self, file_hash):
        report = self.get_file_report(file_hash)
        if not report:
            return []

        results = report.get('data', {}).get('attributes', {}).get('last_analysis_results', {})
        detected = []

        for av_name, av_data in results.items():
            if av_data.get('category') == 'malicious':
                detected.append({
                    'name': av_name,
                    'result': av_data.get('result', 'Обнаружено')
                })

        return detected
