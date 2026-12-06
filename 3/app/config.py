import json
import math
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


@dataclass(frozen=True)
class AppConfig:
    interval: float
    logs: Path
    max_bytes: int
    backups: int
    compress: bool
    reports: Path
    period: float
    top: int
    host: str
    port: int
    timeout: float
    duration_max_processes: int = 0

    @classmethod
    def load(cls, path):
        path = Path(path).resolve()
        data = json.loads(path.read_text(encoding="utf8"))

        def value(section, key, types, valid):
            try:
                item = data[section][key]
            except (TypeError, KeyError):
                raise ValueError(f"Missing {section}.{key}") from None
            if type(item) not in types or not valid(item):
                raise ValueError(f"Invalid {section}.{key}")
            return item

        def positive(section, key):
            return value(section, key, (int, float), lambda x: math.isfinite(x) and x > 0)

        def string(section, key):
            return value(section, key, (str,), lambda x: x.strip())

        value("smtp", "starttls", (bool,), bool)
        config = cls(positive("monitoring", "interval_seconds"),
                     path.parent / string("logging", "directory"),
                     max(1, int(positive("logging", "max_size_mb") * 1024**2)),
                     value("logging", "backup_count", (int,), lambda x: x >= 0),
                     value("logging", "compress_archives", (bool,), lambda _: True),
                     path.parent / string("report", "directory"),
                     positive("report", "max_period_seconds"),
                     value("report", "top_processes", (int,), lambda x: x > 0),
                     string("smtp", "host"),
                     value("smtp", "port", (int,), lambda x: 0 < x < 65536),
                     positive("smtp", "timeout_seconds"),
                     value("report", "duration_max_processes", (int,), lambda x: x >= 0)
                     if "duration_max_processes" in data["report"] else 0)
        load_dotenv(path.parent / ".env")
        return config
