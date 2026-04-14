from unittest.mock import MagicMock, patch

import pytest

from core import VirusTotalScanner


class TestGetFileReport:

    @patch("core.VirusTotalScanner._make_request")
    def test_file_found(self, mock_request):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "data": {
                "attributes": {
                    "md5": "d41d8cd98f00b204e9800998ecf8427e",
                    "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                    "size": 1024,
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "harmless": 50,
                        "undetected": 20,
                    },
                    "last_analysis_results": {},
                },
                "links": {"self": "https://www.virustotal.com/gui/file/abc123"},
            }
        }
        mock_request.return_value = mock_response

        scanner = VirusTotalScanner(api_key="fake_key")
        report = scanner.get_file_report("abc123")

        assert report is not None
        assert report.md5 == "d41d8cd98f00b204e9800998ecf8427e"
        assert report.stats.harmless == 50
        assert report.stats.malicious == 0
        scanner.close()

    @patch("core.VirusTotalScanner._make_request")
    def test_file_not_found(self, mock_request):
        mock_response = MagicMock()
        mock_response.status_code = 404
        mock_request.return_value = mock_response

        scanner = VirusTotalScanner(api_key="fake_key")
        report = scanner.get_file_report("nonexistent")

        assert report is None
        scanner.close()

    @patch("core.VirusTotalScanner._make_request")
    def test_malicious_file(self, mock_request):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 15,
                        "suspicious": 3,
                        "harmless": 10,
                        "undetected": 40,
                    },
                    "last_analysis_results": {
                        "Engine1": {"category": "malicious"},
                        "Engine2": {"category": "malicious"},
                    },
                },
                "links": {"self": ""},
            }
        }
        mock_request.return_value = mock_response

        scanner = VirusTotalScanner(api_key="fake_key")
        report = scanner.get_file_report("malicious_hash")

        assert report is not None
        assert report.is_malicious is True
        assert report.stats.malicious == 15
        assert report.risk_level == "Высокий"
        scanner.close()


class TestScanURL:

    @patch("core.VirusTotalScanner._make_request")
    def test_url_found(self, mock_request):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "harmless": 50,
                        "undetected": 20,
                    },
                    "last_analysis_results": {},
                    "categories": {},
                },
                "links": {"self": "https://www.virustotal.com/gui/url/abc123"},
            }
        }
        mock_request.return_value = mock_response

        scanner = VirusTotalScanner(api_key="fake_key")
        report = scanner.scan_url("https://example.com")

        assert report is not None
        assert report.stats.harmless == 50
        scanner.close()


class TestScannerInitialization:

    def test_init_with_api_key(self):
        scanner = VirusTotalScanner(api_key="test_key")
        assert scanner.api_key == "test_key"
        scanner.close()

    def test_init_without_api_key_uses_config(self):
        with patch("core.config.API_KEY", "config_key"):
            scanner = VirusTotalScanner()
            assert scanner.api_key == "config_key"
            scanner.close()

    def test_init_without_api_key_raises_error(self):
        with patch("core.config.API_KEY", None):
            with pytest.raises(Exception, match="API-ключ"):
                VirusTotalScanner()
