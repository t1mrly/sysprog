import csv
import gzip
import io
import json
import os
import shutil
import threading
import time
from contextlib import ExitStack, contextmanager

COMMON = "timestamp session_id pid process_create_time uid user command".split()
FIELDS = {"events": COMMON + ["event", "details"],
          "metrics": COMMON + "elapsed_seconds cpu_percent memory_bytes".split()}


class EventLogger:
    def __init__(self, config):
        self.config = config
        self.directory = config.logs
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lock = threading.Lock()

    def archives(self, name):
        return sorted(self.directory.glob(f"{name}.*.csv*"))

    def rotate(self, path, name):
        archive = self.directory / f"{name}.{time.time_ns():020}.csv"
        if self.config.compress:
            archive = archive.with_suffix(".csv.gz")
            temporary = archive.with_suffix(".tmp")
            with path.open("rb") as src, gzip.open(temporary, "wb") as dest:
                shutil.copyfileobj(src, dest)
            temporary.replace(archive)
            path.unlink()
        else:
            path.rename(archive)
        archives = self.archives(name)
        for old in archives[:max(0, len(archives) - self.config.backups)]:
            # Record exactly which session/time ranges lost rows on eviction.
            with self.reader(old) as stream:
                limits = {}
                for row in csv.DictReader(stream):
                    stamp = float(row["timestamp"])
                    sid = row["session_id"]
                    low, high = limits.get(sid, (stamp, stamp))
                    limits[sid] = min(low, stamp), max(high, stamp)
            with (self.directory / "retention.jsonl").open("a") as out:
                for sid, (low, high) in limits.items():
                    out.write(json.dumps([sid, low, high, name]) + "\n")
            old.unlink()

    @staticmethod
    def reader(path):
        opener = gzip.open if path.suffix == ".gz" else open
        return opener(path, "rt", encoding="utf8", newline="")

    def append(self, name, rows):
        path = self.directory / f"{name}.csv"
        fields = FIELDS[name]
        with self.lock, ExitStack() as stack:
            stream = None
            buffer = io.StringIO(newline="")
            writer = csv.DictWriter(buffer, fields, extrasaction="ignore")
            for row in rows:
                buffer.seek(0)
                buffer.truncate()
                writer.writerow(row)
                data = buffer.getvalue().encode()
                if stream is None:
                    stream = stack.enter_context(path.open("ab"))
                if stream.tell() and stream.tell() + len(data) > self.config.max_bytes:
                    stream.close()
                    self.rotate(path, name)
                    stream = stack.enter_context(path.open("ab"))
                if not stream.tell():
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write((",".join(fields) + "\r\n").encode())
                stream.write(data)

    def event(self, sid, kind, proc=None, details=None, stamp=None):
        row = dict(vars(proc)) if proc else {}
        row.update(timestamp=time.time() if stamp is None else stamp, session_id=sid,
                   event=kind, details=json.dumps(details or {}, ensure_ascii=False))
        self.append("events", [row])

    @contextmanager
    def snapshot(self, *names):
        # Open inodes survive archive deletion. Bound active files to their captured size.
        with ExitStack() as stack:
            sources = {}
            with self.lock:
                for name in names:
                    sources[name] = []
                    for path in [*self.archives(name), self.directory / f"{name}.csv"]:
                        if path.exists():
                            handle = stack.enter_context(self.reader(path))
                            size = None if path.suffix == ".gz" else path.stat().st_size
                            sources[name].append((handle, size))
                history = self.directory / "retention.jsonl"
                loss = history.read_text().splitlines() if history.exists() else []

            def lines(handle, size):
                while size is None or handle.tell() < size:
                    line = handle.readline()
                    if not line:
                        break
                    yield line

            def rows(name):
                for handle, size in sources[name]:
                    yield from csv.DictReader(lines(handle, size))
            yield rows, loss
