import base64

import pytest

from core import base64_url_encode, parse_stats
from models import ScanStats


class TestBase64UrlEncode:

    def test_encode_standard_url(self):
        url = "https://example.com"
        result = base64_url_encode(url)
        decoded = base64.urlsafe_b64decode(result + "==").decode("utf-8")
        assert decoded == url

    def test_encode_url_with_special_chars(self):
        url = "https://example.com/path?query=value&foo=bar"
        result = base64_url_encode(url)
        decoded = base64.urlsafe_b64decode(result + "==").decode("utf-8")
        assert decoded == url

    def test_encode_no_padding(self):
        url = "https://example.com"
        result = base64_url_encode(url)
        assert "=" not in result

    def test_encode_empty_string(self):
        result = base64_url_encode("")
        assert result == ""


class TestParseStats:

    def test_parse_full_stats(self):
        stats_dict = {
            "malicious": 5,
            "suspicious": 2,
            "harmless": 60,
            "undetected": 5,
            "timeout": 1,
            "unrated": 0,
            "confirmed-timeout": 0,
            "failure": 0,
            "type-unsupported": 1,
        }
        result = parse_stats(stats_dict)

        assert isinstance(result, ScanStats)
        assert result.malicious == 5
        assert result.suspicious == 2
        assert result.harmless == 60
        assert result.undetected == 5

    def test_parse_empty_stats(self):
        result = parse_stats({})

        assert result.malicious == 0
        assert result.suspicious == 0
        assert result.harmless == 0
        assert result.undetected == 0

    def test_parse_partial_stats(self):
        stats_dict = {
            "malicious": 3,
            "harmless": 50,
        }
        result = parse_stats(stats_dict)

        assert result.malicious == 3
        assert result.harmless == 50
        assert result.suspicious == 0

    def test_stats_total(self):
        stats_dict = {
            "malicious": 5,
            "suspicious": 2,
            "harmless": 60,
            "undetected": 5,
        }
        result = parse_stats(stats_dict)
        assert result.total == 72

    def test_stats_detection_ratio(self):
        stats_dict = {
            "malicious": 5,
            "harmless": 60,
            "undetected": 7,
        }
        result = parse_stats(stats_dict)
        assert result.detection_ratio == "5/72"
