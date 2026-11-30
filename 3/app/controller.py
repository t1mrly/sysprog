import queue
import threading
import time
import uuid

from .event_logger import EventLogger
from .mailer import EmailSender
from .monitor import ProcessMonitor
from .report import ReportGenerator
from .tracer import SyscallTracer


class AuditController:
    def __init__(self, config):
        self.config = config
        self.logger = EventLogger(config)
        self.tracer = SyscallTracer()
        self.messages = queue.SimpleQueue()
        self.session = None
        self.end = None
        self.worker = self.report_worker = None
        self.stop_flag = threading.Event()
        self.trace_pid = None
        self.trace_lock = threading.Lock()

    @property
    def running(self):
        return bool(self.worker and self.worker.is_alive())

    @property
    def sending(self):
        return bool(self.report_worker and self.report_worker.is_alive())

    def start(self):
        if self.running:
            return
        self.session, self.begin, self.end = uuid.uuid4().hex, time.time(), None
        self.stop_flag.clear()
        self.messages.put(("rows", []))

        def collect():
            monitor = ProcessMonitor()
            try:
                self.logger.event(self.session, "SESSION_START", stamp=self.begin)
                while not self.stop_flag.is_set():
                    tick = time.monotonic()
                    rows, changes = monitor.poll()
                    stamp = time.time()
                    for kind, proc in changes:
                        self.logger.event(self.session, kind, proc, stamp=stamp)
                    self.logger.append("metrics", (dict(vars(p), session_id=self.session, timestamp=stamp)
                                                   for p in rows))
                    self.messages.put(("rows", rows))
                    self.stop_flag.wait(max(0, self.config.interval - (time.monotonic()-tick)))
            except Exception as exc:
                self.messages.put(("status", f"Monitor failed: {exc}"))
            finally:
                self.stop_flag.set()
                with self.trace_lock:
                    self.tracer.stop()
                self.end = time.time()
                try:
                    self.logger.event(self.session, "SESSION_STOP", stamp=self.end)
                except OSError as exc:
                    self.messages.put(("status", f"Cannot save session: {exc}"))

        self.worker = threading.Thread(target=collect, name="process-monitor")
        self.worker.start()

    def stop(self):
        self.stop_flag.set()

    def trace(self, proc):
        with self.trace_lock:
            if not self.running or self.stop_flag.is_set() or self.trace_pid is not None:
                return
            self.trace_pid = proc.pid

            def record(stamp, kind, details):
                self.logger.event(self.session, kind, proc, details, stamp)

            def finished(error, attached):
                try:
                    if attached:
                        record(None, "TRACE_STOP", {})
                    if error:
                        self.messages.put(("status", error))
                        record(None, "ERROR", {"message": error})
                finally:
                    self.trace_pid = None
            try:
                self.tracer.start(proc, record, finished)
            except Exception:
                self.trace_pid = None
                raise

    def send(self, recipient):
        if not self.session or self.sending:
            return
        args = self.session, self.begin, self.end or time.time()

        def work():
            location = ""
            try:
                text, images = ReportGenerator(self.config, self.logger).generate(*args)
                location = f" Report saved in {images[0].parent}"
                EmailSender(self.config).send(recipient, text, images)
                message = "Report sent."
            except Exception as exc:
                message = f"Report error: {exc}"
            self.messages.put(("status", message + location))
        self.report_worker = threading.Thread(target=work, name="report")
        self.report_worker.start()

    def shutdown(self):
        self.stop()
        for thread in (self.worker, self.report_worker):
            if thread:
                thread.join()
