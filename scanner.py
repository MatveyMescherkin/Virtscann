import sys
import os
import argparse
from virus_total_api import VirusTotalAPI
from logger_config import logger

class VirusTotalScanner:
    def __init__(self):
        self.api = VirusTotalAPI()
        logger.info('Сканер запущен')

    def show_stats(self, stats):
        print('РЕЗУЛЬТАТ ПРОВЕРКИ')
        print(f' Безопасные (harmless):     {stats.get("harmless", 0)}')
        print(f' Подозрительные (suspicious): {stats.get("suspicious", 0)}')
        print(f' Вредоносные (malicious):   {stats.get("malicious", 0)}')
        print(f' Не обнаружено (undetected): {stats.get("undetected", 0)}')

        if stats.get('malicious', 0) > 0:
            print('\n ВНИМАНИЕ! Обнаружены вредоносные программы! ')
        elif stats.get('suspicious', 0) > 0:
            print('\n Внимание! Есть подозрительные компоненты!')
        else:
            print('\n Объект безопасен')

    def check_by_hash(self, file_hash):
        logger.info(f'Проверка по хешу: {file_hash}')

        report = self.api.get_file_report(file_hash)
        if not report:
            print(f'\n Отчёт для хеша {file_hash[:20]}... не найден')
            return None

        attrs = report.get('data', {}).get('attributes', {})
        stats = self.api.parse_stats(attrs.get('last_analysis_stats', {}))

        print(f'\n Информация о файле:')
        print(f'Имя: {attrs.get("meaningful_name", "Неизвестно")}')
        print(f'Размер: {attrs.get("size", 0)} байт ({attrs.get("size", 0) / 1024:.2f} КБ)')
        print(f'SHA-256: {file_hash}')

        file_type = attrs.get('type_description', 'Неизвестно')
        print(f'   Тип: {file_type}')

        self.show_stats(stats)

        detections = self.api.get_detections(file_hash)
        if detections:
            print(f'\n Антивирусы, которые обнаружили угрозу ({len(detections)} шт.):')
            for av in detections[:15]:
                print(f'   - {av["name"]}: {av["result"]}')
            if len(detections) > 15:
                print(f'   ... и ещё {len(detections) - 15} антивирусов')

        return stats

    def check_file(self, filepath):
        logger.info(f'Проверка файла: {filepath}')

        print(f'\n Файл: {filepath}')
        print(' Вычисляем SHA-256...')

        file_hash = self.api.get_sha256(filepath)
        if not file_hash:
            print(' Не удалось вычислить хеш файла')
            return None

        print(f' Хеш: {file_hash}')

        print('\n Ищем отчёт в VirusTotal...')
        report = self.api.get_file_report(file_hash)

        if report:
            print(' Отчёт найден! (файл уже проверяли ранее)')
            attrs = report.get('data', {}).get('attributes', {})
            stats = self.api.parse_stats(attrs.get('last_analysis_stats', {}))

            print(f'\n Файл: {attrs.get("meaningful_name", "Неизвестно")}')
            print(f'Размер: {attrs.get("size", 0)} байт ({attrs.get("size", 0) / 1024:.2f} КБ)')
            print(f'Тип: {attrs.get("type_description", "Неизвестно")}')

            self.show_stats(stats)

            detections = self.api.get_detections(file_hash)
            if detections:
                print(f'\n Обнаружили ({len(detections)} антивирусов):')
                for av in detections[:15]:
                    print(f'   - {av["name"]}: {av["result"]}')
                if len(detections) > 15:
                    print(f'   ... и ещё {len(detections) - 15} антивирусов')

            return stats
        else:
            size = os.path.getsize(filepath)
            size_mb = size / 1024 / 1024

            if size_mb <= 32:
                print(' Файл новый, загружаем для анализа...')
                try:
                    analysis_id = self.api.upload_file(filepath)
                    if not analysis_id:
                        print(' Не удалось загрузить файл')
                        return None

                    print(' Анализируем (обычно 1-2 минуты)...')
                    result = self.api.wait_analysis(analysis_id)

                    if not result:
                        print(' Не удалось получить результат')
                        return None

                    attrs = result.get('data', {}).get('attributes', {})
                    stats = self.api.parse_stats(attrs.get('stats', {}))

                    self.show_stats(stats)

                    logger.info(f'Результат: {stats}')
                    return stats

                except Exception as e:
                    print(f' Ошибка: {e}')
                    return None
            elif size_mb <= 650:
                print(f' Файл {size_mb:.1f} МБ (> 32 МБ), используем загрузку через upload_url...')
                try:
                    analysis_id = self.api.upload_large_file(filepath)
                    if not analysis_id:
                        print(' Не удалось загрузить файл')
                        return None

                    print(' Анализируем (обычно 1-2 минуты)...')
                    result = self.api.wait_analysis(analysis_id)

                    if not result:
                        print(' Не удалось получить результат')
                        return None

                    attrs = result.get('data', {}).get('attributes', {})
                    stats = self.api.parse_stats(attrs.get('stats', {}))

                    self.show_stats(stats)

                    logger.info(f'Результат: {stats}')
                    return stats

                except Exception as e:
                    print(f' Ошибка: {e}')
                    return None
            else:
                print(f' Файл {size_mb:.1f} МБ превышает максимальный размер (650 МБ)')
                logger.error(f'Файл слишком большой: {size_mb:.1f} МБ')
                return None

    def check_url(self, url):
        logger.info(f'Проверка URL: {url}')

        print(f'\n URL: {url}')
        print(' Отправляем на проверку...')

        try:
            scan_result = self.api.scan_url(url)
            if not scan_result:
                print(' Ошибка при отправке URL')
                return None

            analysis_id = scan_result.get('data', {}).get('id')

            if analysis_id:
                print(' Анализируем URL...')
                result = self.api.wait_analysis(analysis_id)

                if result:
                    attrs = result.get('data', {}).get('attributes', {})
                    stats = self.api.parse_stats(attrs.get('stats', {}))
                    self.show_stats(stats)

                    categories = attrs.get('categories', {})
                    if categories:
                        print('\n Категории URL:')
                        for source, category in list(categories.items())[:5]:
                            print(f'   - {source}: {category}')
                        if len(categories) > 5:
                            print(f'   ... и ещё {len(categories) - 5} категорий')

                    reputation = attrs.get('reputation', None)
                    if reputation is not None:
                        print(f'\n Репутация: {reputation}')
                        if reputation < 0:
                            print('ВНИМАНИЕ! Низкая репутация URL!')
                        elif reputation > 50:
                            print('Хорошая репутация')

                    link = attrs.get('link', None)
                    if link:
                        print(f'\n Полный отчёт: {link}')

                    return stats
            else:
                print(' Получаем существующий отчёт...')
                url_report = self.api.get_url_report(url)
                if url_report:
                    attrs = url_report.get('data', {}).get('attributes', {})
                    stats = self.api.parse_stats(attrs.get('last_analysis_stats', {}))
                    self.show_stats(stats)

                    categories = attrs.get('categories', {})
                    if categories:
                        print('\n Категории URL:')
                        for source, category in list(categories.items())[:5]:
                            print(f'   - {source}: {category}')

                    link = attrs.get('link', None)
                    if link:
                        print(f'\n Полный отчёт: {link}')

                    return stats

            print(' Не удалось получить результат')
            return None

        except Exception as e:
            print(f' Ошибка: {e}')
            logger.error(f'Ошибка при проверке URL: {e}')
            return None

    def interactive(self):
        print('VirusTotal Scanner - Интерактивный режим')

        while True:
            print('\nЧто хотите проверить?')
            print('1 - Файл на диске')
            print('2 - URL-адрес')
            print('3 - SHA-256 хеш')
            print('4 - Выйти')

            choice = input('\nВаш выбор (1-4): ').strip()

            if choice == '1':
                path = input('Введите путь к файлу: ').strip()
                if path:
                    self.check_file(path)
                else:
                    print(' Путь не может быть пустым')

            elif choice == '2':
                url = input('Введите URL (с http:// или https://): ').strip()
                if url:
                    self.check_url(url)
                else:
                    print(' URL не может быть пустым')

            elif choice == '3':
                hash_val = input('Введите SHA-256 хеш (64 символа): ').strip()
                if hash_val and len(hash_val) == 64:
                    self.check_by_hash(hash_val)
                else:
                    print(' Хеш должен содержать 64 символа (0-9a-f)')

            elif choice == '4':
                print('До свидания!')
                logger.info('Завершение работы')
                break

            else:
                print(' Неверный выбор, выберите 1, 2, 3 или 4')

def main():
    parser = argparse.ArgumentParser(description='VirusTotal Scanner - проверка файлов и URL')

    group = parser.add_mutually_exclusive_group()
    group.add_argument('--file', '-f', type=str, help='Путь к файлу для проверки')
    group.add_argument('--url', '-u', type=str, help='URL для проверки')
    group.add_argument('--hash', '-ha', type=str, help='SHA-256 хеш для проверки')
    group.add_argument('--interactive', '-i', action='store_true', help='Интерактивный режим с меню')

    args = parser.parse_args()

    scanner = VirusTotalScanner()

    if args.file:
        scanner.check_file(args.file)
    elif args.url:
        scanner.check_url(args.url)
    elif args.hash:
        scanner.check_by_hash(args.hash)
    elif args.interactive:
        scanner.interactive()
    else:
        parser.print_help()

if __name__ == '__main__':
    main()
