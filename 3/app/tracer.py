import ast
import os
import re
import signal
import stat
import subprocess
import threading

import psutil

CALLS = ("open,openat,creat,write,writev,pwrite64,truncate,ftruncate,unlink,unlinkat,"
         "rename,renameat,renameat2,connect,accept,accept4,sendto,sendmsg,sendmmsg,"
         "recvfrom,recvmsg,recvmmsg,read,readv")
QUOTED = r'"(?:\\.|[^"\\])*"'


def arguments(source):
    """Split at top-level commas, skipping nested structures and quoted strings."""
    parts, start, depth = [], 0, 0
    for match in re.finditer(QUOTED + r'|->|[<>{}\[\](),]', source):
        token = match[0]
        if token in ("<", "{", "[", "("):
            depth += 1
        elif token in (">", "}", "]", ")"):
            depth = max(0, depth - 1)
        elif token == "," and depth == 0:
            parts.append(source[start:match.start()].strip())
            start = match.end()
    return parts + [source[start:].strip()]


class TraceParser:
    def __init__(self, pid):
        self.pid = pid
        self.pending = None

    def parse(self, line):
        head = re.match(r"^(\d+\.\d+) (.*)", line.strip())
        if not head:
            return
        stamp, body = float(head[1]), head[2]
        if body.endswith("<unfinished ...>"):
            self.pending = body.removesuffix("<unfinished ...>").rstrip()
            return
        resumed = re.match(r"<\.\.\. (\w+) resumed>(.*)", body)
        if resumed:
            prefix, self.pending = self.pending, None
            if not prefix or not prefix.startswith(resumed[1] + "("):
                return
            body = prefix + resumed[2]
        match = re.fullmatch(r"(\w+)\((.*)\)\s+=\s+(\d+)(?:<(.*)>)?", body)
        if not match:
            return
        call, src, count, result_fd = match.groups()
        args = arguments(src)
        n = int(count)
        info = {"syscall": call}
        fd = re.fullmatch(r"(\d+)<(.+)>", args[0])
        label = fd[2] if fd else ""
        sock = re.match(r"(?:TCP|UDP|SCTP|UNIX|NETLINK|RAW|PACKET)[\w-]*:\[([^\]]*)\]", label)

        def path(i):
            value = args[i]
            if not re.fullmatch(QUOTED, value):
                raise ValueError
            result = ast.literal_eval(value)
            if not result.startswith("/") and i > 0:
                directory = re.fullmatch(r"(?:AT_FDCWD|\d+)<(/.+?|/)>", args[i-1])
                if directory:
                    result = os.path.join(directory[1], result)
            return result

        try:
            if call in ("open", "openat", "creat"):
                i = int(call == "openat")
                flags = args[i+1].split("|") if call != "creat" else ["O_CREAT", "O_TRUNC"]
                info["path"] = result_fd or path(i)
                if "O_CREAT" in flags:
                    kind = "FILE_CREATE" if "O_EXCL" in flags else "FILE_OPEN_CREATE"
                elif "O_TRUNC" in flags:
                    kind = "FILE_MODIFY"
                else:
                    return
            elif call.startswith("rename"):
                i, j = (0, 1) if call == "rename" else (1, 3)
                info.update(path=path(i), destination=path(j))
                kind = "FILE_RENAME"
            elif call in ("unlink", "unlinkat", "truncate"):
                info["path"] = path(int(call == "unlinkat"))
                kind = "FILE_MODIFY" if call == "truncate" else "FILE_DELETE"
            elif call in ("connect", "accept", "accept4") or call.startswith(("send", "recv")) or (
                    sock and call in ("read", "readv", "write", "writev")):
                if call == "connect":
                    kind = "NET_CONNECT"
                elif call.startswith("accept"):
                    kind = "NET_ACCEPT"
                else:
                    kind = "NET_SEND" if call.startswith(("write", "send")) else "NET_RECV"
                    if n == 0 and (call in ("read", "readv", "write", "writev")
                                   or label.startswith("TCP")):
                        return
                    if call.endswith("mmsg"):
                        info["messages"] = n
                        lengths = re.findall(r"\bmsg_len=(\d+)\s*}", args[1])
                        if len(lengths) >= n:
                            info["bytes"] = sum(map(int, lengths[:n]))
                    else:
                        info["bytes"] = n
                # Extract address metadata only from sockaddr fields.
                addr = re.search(r'(?:sin_addr=inet_addr\(|inet_pton\(AF_INET6, )"([\da-fA-F.:]+)"', src)
                port = re.search(r'sin6?_port=htons\((\d+)\)', src)
                if addr:
                    info["address"] = addr[1]
                if port:
                    info["port"] = int(port[1])
                if sock and "->" in sock[1]:
                    info["peer"] = sock[1].split("->", 1)[1]
            elif call in ("write", "writev", "pwrite64", "ftruncate") and fd and label.startswith("/"):
                descriptor = f"/proc/{self.pid}/fd/{fd[1]}"
                if os.readlink(descriptor) != label or not stat.S_ISREG(os.stat(descriptor).st_mode):
                    return
                if call != "ftruncate":
                    if not n:
                        return
                    info["bytes"] = n
                info["path"] = label
                kind = "FILE_MODIFY"
            else:
                return
        except (IndexError, SyntaxError, ValueError, OSError):
            return
        return stamp, kind, info


class SyscallTracer:
    def __init__(self):
        self.child = None
        self.thread = None
        self.lock = threading.Lock()

    def start(self, proc, callback, finished):
        with self.lock:
            if self.child or proc.pid == os.getpid():
                raise ValueError("Select another process to trace.")
            if psutil.Process(proc.pid).create_time() != proc.process_create_time:
                raise ValueError("Selected process has exited.")
            try:
                child = subprocess.Popen(
                    ["strace", "-ttt", "-yy", "-s", "0", "-e", "trace=" + CALLS, "-p", str(proc.pid)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                    text=True, errors="replace", env={**os.environ, "LC_ALL": "C"})
            except FileNotFoundError:
                raise ValueError("Install strace to enable tracing.") from None
            self.child = child

            def read():
                parser = TraceParser(proc.pid)
                error = None
                attached = False
                try:
                    for line in child.stderr:
                        if line.startswith("strace:") and "attached" in line and not attached:
                            if psutil.Process(proc.pid).create_time() != proc.process_create_time:
                                raise ValueError
                            callback(None, "TRACE_START", {})
                            attached = True
                        if line.startswith("strace:") and "Operation not permitted" in line:
                            error = "Attach denied. Check ownership and Yama policy."
                        item = parser.parse(line) if attached else None
                        if item:
                            callback(*item)
                    code = child.wait()
                    if code and code != -signal.SIGINT and not error:
                        error = "strace failed. Check process availability and permissions."
                except Exception:
                    error = "Trace interrupted while reading or recording events."
                finally:
                    if child.poll() is None:
                        child.kill()
                    child.wait()
                    child.stderr.close()
                    try:
                        finished(error, attached)
                    finally:
                        with self.lock:
                            self.child = None

            self.thread = threading.Thread(target=read, name="strace")
            self.thread.start()

    def stop(self):
        with self.lock:
            child, thread = self.child, self.thread
        if child and child.poll() is None:
            child.send_signal(signal.SIGINT)
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
        if thread:
            thread.join()
