import unittest
import os
import sys
import tempfile
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from virus_total_api import VirusTotalAPI

class TestVirusTotalAPI(unittest.TestCase):

    def setUp(self):
        self.old_key = os.environ.get('VIRUSTOTAL_API_KEY')
        os.environ['VIRUSTOTAL_API_KEY'] = 'test_key_for_testing'
        self.api = VirusTotalAPI()

    def tearDown(self):
        if self.old_key:
            os.environ['VIRUSTOTAL_API_KEY'] = self.old_key
        elif 'VIRUSTOTAL_API_KEY' in os.environ:
            del os.environ['VIRUSTOTAL_API_KEY']

    def test_base64_encode(self):
        result = VirusTotalAPI.encode_base64('https://example.com')
        self.assertEqual(result, 'aHR0cHM6Ly9leGFtcGxlLmNvbQ')

        result = VirusTotalAPI.encode_base64('')
        self.assertEqual(result, '')

        result = VirusTotalAPI.encode_base64('тест')
        self.assertIsInstance(result, str)
        self.assertTrue(len(result) > 0)

    def test_parse_stats(self):
        stats_in = {'malicious': 5, 'suspicious': 2, 'harmless': 10, 'undetected': 50}
        stats_out = VirusTotalAPI.parse_stats(stats_in)

        self.assertEqual(stats_out['malicious'], 5)
        self.assertEqual(stats_out['suspicious'], 2)
        self.assertEqual(stats_out['harmless'], 10)
        self.assertEqual(stats_out['undetected'], 50)

        stats_out = VirusTotalAPI.parse_stats({})
        self.assertEqual(stats_out['malicious'], 0)
        self.assertEqual(stats_out['suspicious'], 0)
        self.assertEqual(stats_out['harmless'], 0)
        self.assertEqual(stats_out['undetected'], 0)

        stats_out = VirusTotalAPI.parse_stats({'malicious': 3})
        self.assertEqual(stats_out['malicious'], 3)
        self.assertEqual(stats_out['suspicious'], 0)

    def test_sha256(self):
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as tmp:
            tmp.write('Hello VirusTotal!')
            tmp_path = tmp.name

        try:
            hash_result = self.api.get_sha256(tmp_path)

            self.assertIsNotNone(hash_result)
            self.assertEqual(len(hash_result), 64)

            self.assertTrue(all(c in '0123456789abcdef' for c in hash_result))

        finally:
            os.unlink(tmp_path)

    def test_sha256_file_not_found(self):
        result = self.api.get_sha256('nonexistent_file_12345.txt')
        self.assertIsNone(result)

    @patch.object(VirusTotalAPI, 'request')
    def test_get_file_report_success(self, mock_request):
        mock_response = {
            'data': {
                'attributes': {
                    'last_analysis_stats': {
                        'malicious': 0,
                        'suspicious': 1,
                        'harmless': 70,
                        'undetected': 5
                    }
                }
            }
        }
        mock_request.return_value = mock_response

        result = self.api.get_file_report('test_hash_123')

        self.assertEqual(result, mock_response)
        mock_request.assert_called_once_with('GET', 'files/test_hash_123')

    @patch.object(VirusTotalAPI, 'request')
    def test_get_file_report_not_found(self, mock_request):
        mock_request.return_value = None

        result = self.api.get_file_report('unknown_hash')

        self.assertIsNone(result)
        mock_request.assert_called_once_with('GET', 'files/unknown_hash')

    def test_init_without_api_key(self):
        old_key = os.environ.get('VIRUSTOTAL_API_KEY')
        if 'VIRUSTOTAL_API_KEY' in os.environ:
            del os.environ['VIRUSTOTAL_API_KEY']

        with self.assertRaises(ValueError):
            VirusTotalAPI()

        if old_key:
            os.environ['VIRUSTOTAL_API_KEY'] = old_key

    def test_parse_stats_with_none_values(self):
        stats_in = {'malicious': None, 'suspicious': None, 'harmless': None, 'undetected': None}
        stats_out = VirusTotalAPI.parse_stats(stats_in)

        self.assertIsNone(stats_out['malicious'])

    def test_sha256_empty_file(self):
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as tmp:
            tmp_path = tmp.name

        try:
            hash_result = self.api.get_sha256(tmp_path)
            self.assertIsNotNone(hash_result)
            self.assertEqual(len(hash_result), 64)
        finally:
            os.unlink(tmp_path)

if __name__ == '__main__':
    unittest.main()
