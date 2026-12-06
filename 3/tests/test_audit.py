import io
import json
import smtplib
import time
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock, patch

import psutil
import pytest

from app.config import AppConfig
from app.controller import AuditController
from app.event_logger import EventLogger
from app.gui.log_window import matches
from app.gui.main_window import visible
from app.mailer import EmailSender
from app.monitor import ProcessInfo, ProcessMonitor, username
from app.report import ReportGenerator
from app.tracer import SyscallTracer, TraceParser

ROOT = Path(__file__).resolve().parents[1]
P = ProcessInfo(42, 1, 1000, "Alice", "demo", 20, None, 2048)


@pytest.fixture
def cfg(tmp_path):
    config = tmp_path / "config.json"
    config.write_bytes((ROOT / "config.json").read_bytes())
    return AppConfig.load(config)


def test_config(cfg, tmp_path):
    assert cfg.logs == tmp_path / "logs" and cfg.interval == 1
    p = tmp_path / "config.json"
    data = json.loads(p.read_text())
    data["smtp"]["starttls"] = False
    p.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="starttls"):
        AppConfig.load(p)


def test_username():
    username.cache_clear()
    with patch("pwd.getpwuid") as get:
        get.return_value.pw_name = "alice"
        assert username(44) == username(44) == "alice"
        get.assert_called_once()
        get.side_effect = KeyError
        assert username(45) == "45"
    username.cache_clear()


def test_poll():
    mon = ProcessMonitor()
    proc = MagicMock()
    proc.create_time.return_value = 1
    proc.uids.return_value.real = 0
    proc.name.return_value = "demo"
    proc.memory_info.return_value.rss = 20
    proc.cpu_percent.return_value = 180
    with patch("psutil.pids", return_value=[42]) as pids, patch("psutil.Process", return_value=proc):
        rows, changes = mon.poll()
        assert not changes and rows[0].cpu_percent is None
        assert mon.poll()[0][0].cpu_percent == 180
        proc.name.side_effect = psutil.AccessDenied(42)
        assert mon.poll() == ([], [])
        proc.name.side_effect = None
        proc.create_time.return_value = 2
        _, changes = mon.poll()
        assert [(k, p.key) for k, p in changes] == [("PROCESS_EXIT", (42, 1)), ("PROCESS_START", (42, 2))]
        pids.return_value = []
        assert mon.poll()[1][0][0] == "PROCESS_EXIT"


def test_filters():
    p2 = replace(P, pid=9, command="ZZ", cpu_percent=120)
    assert visible([P, p2], "ali", "pid", False) == [p2, P]
    assert visible([P, p2], "", "cpu_percent", True) == [p2, P]
    assert visible([P, p2], "EM", "elapsed_seconds", True) == [P]
    row = dict(user="Alice", pid="42", event="TRACE_START", timestamp="12", command="demo")
    filters = dict(user="AL", pid="42", event="", command="em")
    assert matches(row, filters, 10, 12)
    assert not matches(row, filters, 13, 14)


@pytest.mark.parametrize("line,kind", [
    ('openat(AT_FDCWD, "/a", O_WRONLY|O_CREAT|O_EXCL, 0600) = 3</a>', "FILE_CREATE"),
    ('creat("/a", 0600) = 3</a>', "FILE_OPEN_CREATE"),
    ('open("/a", O_TRUNC|O_WRONLY) = 3</a>', "FILE_MODIFY"),
    ('open("/a", O_RDONLY) = 3</a>', None),
    ('renameat2(3</x>, "a", 4</y>, "b", 0) = 0', "FILE_RENAME"),
    ('unlink("/a") = -1 ENOENT', None),
    ('unlinkat(3</x>, "a", 0) = 0', "FILE_DELETE"),
    ('read(3<TCP:[127.0.0.1:1->127.0.0.1:2]>, ""..., 4) = 4', "NET_RECV"),
    ('write(3<TCP:[1->2]>, ""..., 4) = 4', "NET_SEND"),
    ('write(3<pipe:[5]>, ""..., 4) = 4', None),
    ('connect(4, {sin_port=htons(80), sin_addr=inet_addr("127.0.0.1")}, 16) = 0', "NET_CONNECT"),
    ('accept4(4, NULL, NULL, SOCK_CLOEXEC) = 5<TCP:[1->2]>', "NET_ACCEPT"),
    ('sendmmsg(4, [], 2, 0) = 2', "NET_SEND"),
    ('recvmsg(4, {}, 0) = 3', "NET_RECV"),
    ('unknown() = 0', None),
])
def test_parser(line, kind):
    result = TraceParser(42).parse("10.25 " + line)
    assert (result[1] if result else None) == kind
    if line.startswith("sendmmsg"):
        assert "bytes" not in result[2]


def test_file_fd(tmp_path):
    import os
    with (tmp_path / "data").open("wb") as f:
        parser = TraceParser(os.getpid())
        assert parser.parse(f'10.0 write({f.fileno()}<{f.name}>, ""..., 4 <unfinished ...>') is None
        assert parser.parse('11.0 <... write resumed>) = 4')[1:] == (
            "FILE_MODIFY", {"syscall": "write", "bytes": 4, "path": f.name})


def test_tracer_mock():
    child = MagicMock()
    child.stderr = io.StringIO("strace: Process 42 attached\n10.0 unlink(\"/a\") = 0\n")
    child.wait.return_value = 0
    proc = MagicMock()
    proc.create_time.return_value = 1
    callback, finished = MagicMock(), MagicMock()
    with patch("psutil.Process", return_value=proc), patch("subprocess.Popen", return_value=child) as popen:
        tracer = SyscallTracer()
        tracer.start(P, callback, finished)
        tracer.thread.join(2)
        assert isinstance(popen.call_args.args[0], list)
        assert [c.args[1] for c in callback.call_args_list] == ["TRACE_START", "FILE_DELETE"]
        finished.assert_called_once_with(None, True)


def test_rotation(cfg):
    logger = EventLogger(replace(cfg, max_bytes=260, backups=2))
    for i in range(15):
        logger.event("s", "PROCESS_START", replace(P, command='hello,"world"\n'), stamp=i)
    with logger.snapshot("events") as (rows, loss):
        restored = list(rows("events"))
    assert 0 < len(restored) < 15 and restored[-1]["timestamp"] == "14"
    assert restored[-1]["command"] == 'hello,"world"\n'
    assert loss and len(logger.archives("events")) == 2
    assert all(p.suffix == ".gz" for p in logger.archives("events"))


def test_report_email(cfg, monkeypatch):
    cfg = replace(cfg, period=10)
    logger = EventLogger(cfg)
    for t, cpu in [(1, 900), (11, None), (12, 150)]:
        logger.append("metrics", [dict(vars(P), timestamp=t, session_id="s", cpu_percent=cpu)])
    logger.event("s", "PROCESS_EXIT", P, stamp=15)
    logger.event("other", "PROCESS_START", P, stamp=15)
    from matplotlib.axes import Axes
    bars = []
    original = Axes.barh

    def capture(ax, y, width, **kwargs):
        bars.append(width)
        return original(ax, y, width, **kwargs)

    with patch.object(Axes, "barh", capture):
        summary, images = ReportGenerator(cfg, logger).generate("s", 0, 20)
    assert bars == [[2048/1024**2], [150], [5]]
    assert "Starts: 0; exits: 1" in summary and "Peak CPU (%): 150" in summary
    assert [p.name for p in images] == ["memory.png", "cpu.png", "duration.png"]
    assert all(p.read_bytes().startswith(b"\x89PNG") for p in images)
    monkeypatch.setenv("SMTP_USERNAME", "test@example.com")
    monkeypatch.setenv("SMTP_PASSWORD", "dummy")
    with patch("smtplib.SMTP") as factory:
        smtp = factory.return_value.__enter__.return_value
        sender = EmailSender(cfg)
        sender.send("test@example.org", summary, images)
        message = smtp.send_message.call_args.args[0]
        assert len(list(message.iter_attachments())) == 3
        smtp.starttls.assert_called_once()
        smtp.login.side_effect = smtplib.SMTPAuthenticationError(535, b"denied")
        with pytest.raises(ValueError, match="authentication"):
            sender.send("test@example.org", summary, images)


def test_session(cfg):
    c = AuditController(cfg)
    assert not c.running
    with patch("app.controller.ProcessMonitor.poll", return_value=([P], [])):
        for _ in range(2):
            c.start()
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                if c.messages.get(timeout=2) == ("rows", [P]):
                    break
            c.shutdown()
    with c.logger.snapshot("events", "metrics") as (rows, _):
        events = list(rows("events"))
        assert [r["event"] for r in events] == ["SESSION_START", "SESSION_STOP"] * 2
        assert len({r["session_id"] for r in events}) == 2
        assert len(list(rows("metrics"))) >= 2


def test_stop_trace_signals_only_strace():
    tracer = SyscallTracer()
    child = tracer.child = MagicMock()
    child.poll.return_value = None
    tracer.thread = MagicMock()
    tracer.stop()
    import signal
    child.send_signal.assert_called_once_with(signal.SIGINT)
    tracer.thread.join.assert_called_once()


def test_missing_smtp(cfg, monkeypatch):
    monkeypatch.delenv("SMTP_USERNAME", raising=False)
    sender = EmailSender(cfg)
    with pytest.raises(ValueError, match="valid recipient"):
        sender.send("bad", "", [])
    with pytest.raises(ValueError, match="SMTP_USERNAME"):
        sender.send("user@example.org", "", [])


def test_report_eviction(cfg):
    logger = EventLogger(replace(cfg, max_bytes=100, backups=0))
    logger.event("s", "SESSION_START", stamp=5)
    logger.event("s", "SESSION_STOP", stamp=15)
    summary, _ = ReportGenerator(cfg, logger).generate("s", 1, 20)
    assert "Incomplete data" in summary and "unavailable" in summary


def test_mmsg_lengths():
    event = TraceParser(42).parse("12.1 sendmmsg(5, [{msg_hdr={}, msg_len=3}, "
                                  "{msg_hdr={}, msg_len=7}], 2, 0) = 2")
    assert event[2]["bytes"] == 10


@pytest.mark.parametrize("setting", [None, 0, 3, -1, True])
def test_duration_config(tmp_path, setting):
    data = json.loads((ROOT / "config.json").read_text())
    if setting is None:
        del data["report"]["duration_max_processes"]
    else:
        data["report"]["duration_max_processes"] = setting
    path = tmp_path / "config.json"
    path.write_text(json.dumps(data))
    if setting is True or setting == -1:
        with pytest.raises(ValueError, match="duration_max_processes"):
            AppConfig.load(path)
    else:
        assert AppConfig.load(path).duration_max_processes == (setting or 0)


@pytest.mark.parametrize("case", ["ok", "missing", "denied", "reuse", "self", "init", "kill_error", "zombie"])
def test_termination(case):
    import os
    from app.termination import terminate
    row = replace(P, pid={"self": os.getpid(), "init": 1}.get(case, 42))
    with patch("app.termination.psutil.Process") as factory:
        target = factory.return_value
        target.create_time.return_value = 2 if case == "reuse" else 1
        if case == "missing":
            factory.side_effect = psutil.NoSuchProcess(42)
        if case == "zombie":
            target.status.return_value = psutil.STATUS_ZOMBIE
        if case == "denied":
            target.terminate.side_effect = psutil.AccessDenied(42)
        if case == "kill_error":
            target.kill.side_effect = psutil.AccessDenied(42)
        if case == "ok":
            terminate(row)
            target.terminate.assert_called_once()
            target.wait.assert_called_once_with(timeout=3)
        else:
            with pytest.raises((ValueError, psutil.Error)):
                terminate(row, force=case == "kill_error")
            if case not in ("denied", "kill_error"):
                target.terminate.assert_not_called()
                target.kill.assert_not_called()


def test_duration_images(cfg):
    from PIL import Image
    from matplotlib.axes import Axes
    logger = EventLogger(cfg)
    generator = ReportGenerator(replace(cfg, top=1), logger)
    def render():
        labels = []
        original = Axes.set_yticks
        def ticks(ax, positions, texts=None, **kw):
            labels.extend(texts or [])
            return original(ax, positions, texts, **kw)
        with patch.object(Axes, "set_yticks", ticks):
            _, files = generator.generate("s", 0, 100)
        with Image.open(files[-1]) as image:
            image.load()
            return labels, image.height
    empty, small = render()
    assert not empty
    for i in range(81):
        logger.event("s", "PROCESS_START", replace(P, pid=100+i, process_create_time=i), stamp=i)
    labels, tall = render()
    assert labels == [f"demo ({100+i})" for i in range(81)]
    assert tall > small
    generator.config = replace(cfg, duration_max_processes=2)
    assert render()[0] == ["demo (101)", "demo (100)"]


def test_decline_force():
    from app.gui.main_window import MainWindow
    window = MainWindow.__new__(MainWindow)
    window.c = MagicMock()
    with patch("app.gui.main_window.terminate") as signal:
        window.signal_worker(P, "s", cancelled=True)
        for t in __import__("threading").enumerate():
            if t.name == "terminate-process":
                t.join(2)
        signal.assert_not_called()
        assert window.c.logger.event.call_args.args[1] == "PROCESS_TERMINATE_FAILED"


def test_trace_cleanup_after_target_exit():
    child = MagicMock()
    child.stderr = io.StringIO("strace: Process 42 attached\n12.0 +++ killed by SIGTERM +++\n")
    child.wait.return_value = 0
    child.poll.return_value = 0
    finished = MagicMock()
    with patch("psutil.Process") as factory, patch("subprocess.Popen", return_value=child):
        factory.return_value.create_time.return_value = P.process_create_time
        tracer = SyscallTracer()
        tracer.start(P, MagicMock(), finished)
        tracer.thread.join(timeout=2)
        assert not tracer.thread.is_alive()
        assert tracer.child is None and child.stderr.closed
        finished.assert_called_once_with(None, True)
