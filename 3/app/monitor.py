import pwd
import time
from dataclasses import dataclass
from functools import lru_cache

import psutil


@lru_cache(maxsize=4096)
def username(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OSError):
        return str(uid)


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    process_create_time: float
    uid: int
    user: str
    command: str
    elapsed_seconds: float
    cpu_percent: float | None
    memory_bytes: int

    @property
    def key(self):
        return self.pid, self.process_create_time


class ProcessMonitor:
    def __init__(self):
        self.handles = {}
        self.previous = {}
        self.initial = True
        self.unidentified = set()
        self.last_poll = 0

    def poll(self):
        now = time.time()
        current, observed, handles = {}, {}, {}
        unidentified = set()
        for pid in psutil.pids():
            try:
                fresh = psutil.Process(pid)
                key = pid, fresh.create_time()
                proc = self.handles.get(key, fresh)
                with proc.oneshot():
                    uid = proc.uids().real
                    name = proc.name()
                    rss = proc.memory_info().rss
                cpu = proc.cpu_percent(interval=None)
                row = ProcessInfo(pid, key[1], uid, username(uid), name,
                                  max(0, now - key[1]), cpu if key in self.handles else None, rss)
                current[key] = observed[key] = row
                handles[key] = proc
            except (psutil.AccessDenied, psutil.ZombieProcess, PermissionError):
                unidentified.add(pid)
                for key, old in self.previous.items():
                    if key[0] == pid:
                        current[key] = old
            except (psutil.NoSuchProcess, ProcessLookupError):
                continue
        changes = []
        if not self.initial:
            changes.extend(("PROCESS_EXIT", self.previous[k]) for k in self.previous.keys() - current.keys())
            previously_identified = {k[0] for k in self.previous}
            changes.extend(("PROCESS_START", current[k]) for k in current.keys() - self.previous.keys()
                           if k[0] not in self.unidentified or k[1] > self.last_poll
                           or k[0] in previously_identified)
        self.unidentified, self.last_poll = unidentified, now
        self.previous, self.handles, self.initial = current, handles, False
        return list(observed.values()), changes
