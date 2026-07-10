import threading
import time
from pathlib import Path

from siem.database import insert_event
from siem.parser import parse_log_line
from siem.rules import evaluate_rules


class LogCollector:
    """Tail a log file and ingest new lines into the SIEM."""

    def __init__(self, filepath: Path, source: str = "file", poll_interval: float = 1.0):
        self.filepath = Path(filepath)
        self.source = source
        self.poll_interval = poll_interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._position = 0

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        if self.filepath.exists():
            self._position = self.filepath.stat().st_size
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)

    def _run(self) -> None:
        while not self._stop.is_set():
            if self.filepath.exists():
                with open(self.filepath, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(self._position)
                    for line in f:
                        self._ingest_line(line)
                    self._position = f.tell()
            time.sleep(self.poll_interval)

    def _ingest_line(self, line: str) -> None:
        event = parse_log_line(line, source=self.source)
        if event:
            event_id = insert_event(event)
            evaluate_rules(event, event_id)

    def ingest_file(self) -> int:
        """One-shot ingest of an entire log file."""
        count = 0
        if not self.filepath.exists():
            return count
        with open(self.filepath, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                self._ingest_line(line)
                count += 1
        self._position = self.filepath.stat().st_size
        return count


def ingest_text_logs(text: str, source: str = "manual") -> int:
    """Ingest multiple log lines from a string."""
    count = 0
    for line in text.strip().splitlines():
        event = parse_log_line(line, source=source)
        if event:
            event_id = insert_event(event)
            evaluate_rules(event, event_id)
            count += 1
    return count
