import unittest
import os
import sys
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from virus_total_api import VirusTotalAPI
from scanner import VirusTotalScanner

class TestVirusTotalScanner(unittest.TestCase):

    def setUp(self):
        old_key = os.environ.get('VIRUSTOTAL_API_KEY')
        os.environ['VIRUSTOTAL_API_KEY'] = 'test_key'

        self.scanner = VirusTotalScanner()

        if old_key:
            os.environ['VIRUSTOTAL_API_KEY'] = old_key
        elif 'VIRUSTOTAL_API_KEY' in os.environ:
            del os.environ['VIRUSTOTAL_API_KEY']

    @patch.object(VirusTotalAPI, 'get_file_report')
    def test_check_by_hash_no_report(self, mock_report):
        mock_report.return_value = None

        result = self.scanner.check_by_hash('nonexistent_hash')

        self.assertIsNone(result)

    def test_check_file_not_found(self):
        result = self.scanner.check_file('nonexistent_file.txt')

        self.assertIsNone(result)

    @patch.object(VirusTotalAPI, 'get_sha256')
    @patch.object(VirusTotalAPI, 'get_file_report')
    def test_check_file_with_existing_report(self, mock_report, mock_sha):
        mock_sha.return_value = 'abc123' * 11
        mock_report.return_value = {
            'data': {
                'attributes': {
                    'meaningful_name': 'test.exe',
                    'size': 1024,
                    'type_description': 'PE32 executable',
                    'last_analysis_stats': {
                        'malicious': 0,
                        'suspicious': 1,
                        'harmless': 50,
                        'undetected': 10
                    }
                }
            }
        }

        result = self.scanner.check_file('test.exe')

        self.assertIsNotNone(result)
        self.assertEqual(result['malicious'], 0)
        self.assertEqual(result['suspicious'], 1)

    @patch.object(VirusTotalAPI, 'get_file_report')
    def test_check_by_hash_with_report(self, mock_report):
        mock_report.return_value = {
            'data': {
                'attributes': {
                    'meaningful_name': 'sample.exe',
                    'size': 2048,
                    'type_description': 'Win32 EXE',
                    'last_analysis_stats': {
                        'malicious': 5,
                        'suspicious': 2,
                        'harmless': 60,
                        'undetected': 5
                    }
                }
            }
        }

        result = self.scanner.check_by_hash('abc123hash')

        self.assertIsNotNone(result)
        self.assertEqual(result['malicious'], 5)

if __name__ == '__main__':
    unittest.main()
