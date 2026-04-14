import pytest

from models import ScanStats, FileReport, URLReport, AnalysisResult


class TestScanStats:

    def test_default_values(self):
        stats = ScanStats()
        assert stats.malicious == 0
        assert stats.suspicious == 0
        assert stats.harmless == 0
        assert stats.undetected == 0

    def test_custom_values(self):
        stats = ScanStats(malicious=5, suspicious=2, harmless=60)
        assert stats.malicious == 5
        assert stats.suspicious == 2
        assert stats.harmless == 60

    def test_total_calculation(self):
        stats = ScanStats(malicious=5, suspicious=2, harmless=60, undetected=5)
        assert stats.total == 72

    def test_total_with_all_fields(self):
        stats = ScanStats(
            malicious=1,
            suspicious=2,
            harmless=3,
            undetected=4,
            timeout=1,
            unrated=1,
            confirmed_timeout=1,
            failure=1,
            type_unsupported=1,
        )
        assert stats.total == 15

    def test_detection_ratio(self):
        stats = ScanStats(malicious=5, suspicious=2, harmless=60, undetected=5)
        assert stats.detection_ratio == "5/72"

    def test_detection_ratio_zero_malicious(self):
        stats = ScanStats(malicious=0, harmless=10)
        assert stats.detection_ratio == "0/10"


class TestFileReport:

    def test_default_values(self):
        report = FileReport(sha256="abc123")
        assert report.sha256 == "abc123"
        assert report.sha1 == ""
        assert report.md5 == ""
        assert report.file_name == ""
        assert report.file_size == 0
        assert report.flagged_engines == []

    def test_is_malicious_true(self):
        stats = ScanStats(malicious=1)
        report = FileReport(sha256="abc123", stats=stats)
        assert report.is_malicious is True

    def test_is_malicious_false(self):
        stats = ScanStats(malicious=0, harmless=10)
        report = FileReport(sha256="abc123", stats=stats)
        assert report.is_malicious is False

    def test_risk_level_high(self):
        stats = ScanStats(malicious=5)
        report = FileReport(sha256="abc123", stats=stats)
        assert report.risk_level == "Высокий"

    def test_risk_level_medium(self):
        stats = ScanStats(malicious=0, suspicious=2)
        report = FileReport(sha256="abc123", stats=stats)
        assert report.risk_level == "Средний"

    def test_risk_level_low(self):
        stats = ScanStats(malicious=0, suspicious=0, harmless=10)
        report = FileReport(sha256="abc123", stats=stats)
        assert report.risk_level == "Низкий"

    def test_risk_level_unknown(self):
        stats = ScanStats()
        report = FileReport(sha256="abc123", stats=stats)
        assert report.risk_level == "Неизвестный"


class TestURLReport:

    def test_default_values(self):
        report = URLReport(url="https://example.com")
        assert report.url == "https://example.com"
        assert report.id == ""
        assert report.categories == {}
        assert report.flagged_engines == []
        assert report.times_submitted == 0

    def test_is_malicious_true(self):
        stats = ScanStats(malicious=3)
        report = URLReport(url="https://evil.com", stats=stats)
        assert report.is_malicious is True

    def test_is_malicious_false(self):
        stats = ScanStats(malicious=0, harmless=50)
        report = URLReport(url="https://safe.com", stats=stats)
        assert report.is_malicious is False

    def test_risk_level_high(self):
        stats = ScanStats(malicious=10)
        report = URLReport(url="https://evil.com", stats=stats)
        assert report.risk_level == "Высокий"

    def test_risk_level_medium(self):
        stats = ScanStats(malicious=0, suspicious=1)
        report = URLReport(url="https://sus.com", stats=stats)
        assert report.risk_level == "Средний"


class TestAnalysisResult:

    def test_default_values(self):
        result = AnalysisResult(analysis_id="test123")
        assert result.analysis_id == "test123"
        assert result.status == "queued"
        assert result.flagged_engines == []

    def test_is_completed_true(self):
        result = AnalysisResult(analysis_id="test123", status="completed")
        assert result.is_completed is True

    def test_is_completed_false(self):
        result = AnalysisResult(analysis_id="test123", status="queued")
        assert result.is_completed is False

    def test_is_malicious_true(self):
        stats = ScanStats(malicious=5)
        result = AnalysisResult(analysis_id="test123", stats=stats)
        assert result.is_malicious is True

    def test_is_malicious_false(self):
        stats = ScanStats(malicious=0)
        result = AnalysisResult(analysis_id="test123", stats=stats)
        assert result.is_malicious is False
