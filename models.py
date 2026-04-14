from dataclasses import dataclass, field


@dataclass
class ScanStats:
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    timeout: int = 0
    unrated: int = 0
    confirmed_timeout: int = 0
    failure: int = 0
    type_unsupported: int = 0

    @property
    def total(self) -> int:
        return sum(
            [
                self.malicious,
                self.suspicious,
                self.harmless,
                self.undetected,
                self.timeout,
                self.unrated,
                self.confirmed_timeout,
                self.failure,
                self.type_unsupported,
            ]
        )

    @property
    def detection_ratio(self) -> str:
        return f"{self.malicious}/{self.total}"


@dataclass
class FileReport:
    sha256: str
    sha1: str = ""
    md5: str = ""
    file_name: str = ""
    file_size: int = 0
    stats: ScanStats = field(default_factory=ScanStats)
    last_analysis_date: int = 0
    permalink: str = ""
    flagged_engines: list[str] = field(default_factory=list)

    @property
    def is_malicious(self) -> bool:
        return self.stats.malicious > 0

    @property
    def risk_level(self) -> str:
        if self.stats.malicious > 0:
            return "Высокий"
        elif self.stats.suspicious > 0:
            return "Средний"
        elif self.stats.harmless > 0:
            return "Низкий"
        return "Неизвестный"


@dataclass
class URLReport:
    url: str
    id: str = ""
    stats: ScanStats = field(default_factory=ScanStats)
    categories: dict = field(default_factory=dict)
    last_analysis_date: int = 0
    permalink: str = ""
    flagged_engines: list[str] = field(default_factory=list)
    times_submitted: int = 0

    @property
    def is_malicious(self) -> bool:
        return self.stats.malicious > 0

    @property
    def risk_level(self) -> str:
        if self.stats.malicious > 0:
            return "Высокий"
        elif self.stats.suspicious > 0:
            return "Средний"
        elif self.stats.harmless > 0:
            return "Низкий"
        return "Неизвестный"


@dataclass
class AnalysisResult:
    analysis_id: str
    status: str = "queued"
    stats: ScanStats = field(default_factory=ScanStats)
    flagged_engines: list[str] = field(default_factory=list)

    @property
    def is_completed(self) -> bool:
        return self.status == "completed"

    @property
    def is_malicious(self) -> bool:
        return self.stats.malicious > 0
