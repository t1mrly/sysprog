import heapq
import queue
import threading
import tkinter as tk
from datetime import datetime
from tkinter import ttk

from ..event_logger import FIELDS


def matches(row, filters, low, high):
    return (all(filters[k].casefold() in row[k].casefold() for k in ("user", "command"))
            and all(not filters[k] or filters[k] == row[k] for k in ("pid", "event"))
            and low <= float(row["timestamp"]) <= high)


class LogWindow(tk.Toplevel):
    def __init__(self, root, logger):
        super().__init__(root)
        self.title("Event log")
        self.geometry("1050x520")
        self.logger = logger
        self.result = queue.SimpleQueue()
        self.worker = None
        self.cursor = None
        self.page_filters = None
        form = ttk.Frame(self)
        form.pack(fill="x")
        self.filters = {}
        for i, key in enumerate(("user", "command", "pid", "event", "From (ISO)", "To (ISO)")):
            ttk.Label(form, text=key).grid(row=0, column=i)
            var = self.filters[key] = tk.StringVar()
            ttk.Entry(form, textvariable=var, width=17).grid(row=1, column=i)
        self.refresh_button = ttk.Button(form, text="Refresh", command=self.refresh)
        self.refresh_button.grid(row=1, column=6)
        self.clear_button = ttk.Button(form, text="Clear Filters", command=self.clear)
        self.clear_button.grid(row=1, column=7)
        self.note = ttk.Label(self)
        self.note.pack()
        self.older = ttk.Button(self, text="Older events", command=lambda: self.refresh(older=True))
        self.older.pack()
        self.older.state(["disabled"])
        self.table = ttk.Treeview(self, columns=FIELDS["events"], show="headings")
        for key in FIELDS["events"]:
            self.table.heading(key, text=key)
            self.table.column(key, width=115 if key != "details" else 300, stretch=False)
        x = ttk.Scrollbar(self, orient="horizontal", command=self.table.xview)
        y = ttk.Scrollbar(self, command=self.table.yview)
        self.table.configure(xscrollcommand=x.set, yscrollcommand=y.set)
        x.pack(side="bottom", fill="x")
        y.pack(side="right", fill="y")
        self.table.pack(fill="both", expand=True)
        self.refresh()

    def clear(self):
        for v in self.filters.values():
            v.set("")
        self.refresh()

    def refresh(self, older=False):
        if self.refresh_button.instate(["disabled"]):
            return
        values = {k: v.get().strip() for k, v in self.filters.items()}
        cursor = self.cursor if older and values == self.page_filters else None
        self.page_filters = values
        try:
            low, high = (datetime.fromisoformat(values[k]).timestamp() if values[k] else default
                         for k, default in [("From (ISO)", -float("inf")), ("To (ISO)", float("inf"))])
            if low > high:
                raise ValueError
        except ValueError:
            self.note.configure(text="Enter an ordered ISO date/time range.")
            return
        self.refresh_button.state(["disabled"])
        self.clear_button.state(["disabled"])
        self.older.state(["disabled"])
        self.note.configure(text="Reading logs…")

        def read():
            try:
                with self.logger.snapshot("events") as (rows, _):
                    # Ordinal from the newest end is unstable on append. Count equal
                    # timestamps in file order to distinguish one poll's simultaneous events.
                    previous, ordinal = None, 0
                    def candidates():
                        nonlocal previous, ordinal
                        for row in rows("events"):
                            tick = float(row["timestamp"])
                            ordinal = ordinal + 1 if tick == previous else 0
                            previous = tick
                            key = (tick, row["session_id"], row["event"], row["pid"], ordinal)
                            if (cursor is None or key < cursor) and matches(row, values, low, high):
                                yield key, row
                    result = heapq.nlargest(501, candidates(), key=lambda item: item[0])
                self.result.put((result, "Showing 500 matches. Older events are available."
                                 if len(result) > 500 else f"{len(result)} matches"))
            except Exception as exc:
                self.result.put(([], str(exc)))
        self.worker = threading.Thread(target=read)
        self.worker.start()
        self.after(80, self.display)

    def display(self):
        try:
            rows, status = self.result.get_nowait()
        except queue.Empty:
            self.after(80, self.display)
            return
        self.table.delete(*self.table.get_children())
        if len(rows) > 500:
            self.cursor = rows[499][0]
            self.older.state(["!disabled"])
        for _, row in rows[:500]:
            row["timestamp"] = datetime.fromtimestamp(float(row["timestamp"])).isoformat(timespec="seconds")
            self.table.insert("", "end", values=[row[k] for k in FIELDS["events"]])
        self.note.configure(text=status)
        self.refresh_button.state(["!disabled"])
        self.clear_button.state(["!disabled"])
