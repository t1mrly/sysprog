import os
import queue
import threading
import tkinter as tk
from datetime import timedelta
from tkinter import ttk

from .log_window import LogWindow

COLUMNS = dict(pid="PID", user="User", command="Command", elapsed_seconds="Time",
               cpu_percent="CPU, %", memory_bytes="MEM, MB")


def visible(rows, query, key, reverse):
    query = query.casefold()
    rows = [p for p in rows if query in p.user.casefold() or query in p.command.casefold()]

    def sort_value(proc):
        value = getattr(proc, key)
        return value.casefold() if isinstance(value, str) else value
    valid = [p for p in rows if sort_value(p) is not None]
    return sorted(valid, key=sort_value, reverse=reverse) + [p for p in rows if sort_value(p) is None]


class MainWindow:
    def __init__(self, root, controller):
        self.root, self.c = root, controller
        self.rows, self.lookup = [], {}
        self.key, self.reverse = "pid", False
        self.stopper = self.log = None
        self.message = "Ready"
        root.title("Linux process audit")
        root.geometry("970x610")
        form = ttk.Frame(root, padding=6)
        form.pack(fill="x")
        ttk.Label(form, text="Search").pack(side="left")
        self.query = tk.StringVar()
        ttk.Entry(form, textvariable=self.query).pack(side="left", fill="x", expand=True)
        ttk.Button(form, text="Clear", command=lambda: self.query.set("")).pack(side="left")
        root.bind("<Escape>", lambda _: self.query.set(""))
        self.count = ttk.Label(form)
        self.count.pack(side="right")
        panel = ttk.Frame(root)
        panel.pack(fill="both", expand=True)
        self.table = ttk.Treeview(panel, columns=list(COLUMNS), show="headings", selectmode="browse")
        for key, label in COLUMNS.items():
            self.table.heading(key, text=label, command=lambda k=key: self.sort(k))
            self.table.column(key, width=200 if key == "command" else 95)
        scroll = ttk.Scrollbar(panel, command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.table.pack(fill="both", expand=True)
        self.query.trace_add("write", lambda *_: self.render())
        actions = ttk.Frame(root, padding=6)
        actions.pack(fill="x")
        self.buttons = {}
        self.recipient = tk.StringVar()
        for name, fn in [("Start", self.c.start), ("Stop", self.c.stop), ("Log", self.open_log),
                         ("Trace", self.trace), ("Stop Trace", self.stop_trace)]:
            self.button(actions, name, fn)
        ttk.Label(actions, text="Recipient").pack(side="left")
        ttk.Entry(actions, textvariable=self.recipient).pack(side="left", fill="x", expand=True)
        self.button(actions, "Send Report", lambda: self.c.send(self.recipient.get().strip()))
        self.status = ttk.Label(root, padding=5, wraplength=940)
        self.status.pack(fill="x")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.render()
        self.tick()

    def button(self, frame, name, fn):
        def invoke():
            try:
                fn()
            except Exception as exc:
                self.message = str(exc)
            self.controls()
        btn = ttk.Button(frame, text=name, command=invoke)
        btn.pack(side="left")
        self.buttons[name] = btn

    def sort(self, key):
        self.reverse = not self.reverse if self.key == key else False
        self.key = key
        self.render()

    def render(self):
        selected = self.table.selection()
        position = self.table.yview()[0]
        self.table.delete(*self.table.get_children())
        self.lookup.clear()
        for p in visible(self.rows, self.query.get(), self.key, self.reverse):
            iid = str(p.key)
            self.lookup[iid] = p
            self.table.insert("", "end", iid=iid, values=(p.pid, p.user, p.command,
                              str(timedelta(seconds=int(p.elapsed_seconds))),
                              "—" if p.cpu_percent is None else f"{p.cpu_percent:.1f}",
                              f"{p.memory_bytes/1024**2:.1f}"))
        if selected and selected[0] in self.lookup:
            self.table.selection_set(selected[0])
        self.table.yview_moveto(position)
        self.count.configure(text=f"{len(self.lookup)} / {len(self.rows)} processes")

    def open_log(self):
        if self.log and self.log.winfo_exists():
            self.log.lift()
        else:
            self.log = LogWindow(self.root, self.c.logger)

    def trace(self):
        selected = self.table.selection()
        if selected:
            self.c.trace(self.lookup[selected[0]])

    def stop_trace(self):
        self.stopper = threading.Thread(target=self.c.tracer.stop)
        self.stopper.start()

    def controls(self):
        running = self.c.running
        live = running and not self.c.stop_flag.is_set()
        pid = self.c.trace_pid
        selected = self.table.selection()
        stopping = self.stopper and self.stopper.is_alive()
        for key, enabled in {
            "Start": not running, "Stop": live,
            "Trace": live and not pid and not stopping and selected and self.lookup[selected[0]].pid != os.getpid(),
            "Stop Trace": live and pid and not stopping,
            "Send Report": self.c.session and self.recipient.get().strip() and not self.c.sending,
        }.items():
            self.buttons[key].state(["!disabled" if enabled else "disabled"])
        state = "Running" if live else "Stopping" if running else "Stopped"
        self.status.configure(text=f"{state} | Trace: {pid or 'off'} | "
                              + ("Preparing / sending report…" if self.c.sending else self.message))

    def tick(self):
        try:
            while True:
                kind, value = self.c.messages.get_nowait()
                if kind == "rows":
                    self.rows = value
                    self.render()
                else:
                    self.message = value
        except queue.Empty:
            pass
        self.controls()
        self.root.after(120, self.tick)

    def close(self):
        self.c.stop()
        self.root.withdraw()
        self.await_close()

    def await_close(self):
        if (self.c.running or self.c.sending or (self.stopper and self.stopper.is_alive())
                or (self.log and self.log.worker and self.log.worker.is_alive())):
            self.root.after(100, self.await_close)
        else:
            self.root.destroy()
