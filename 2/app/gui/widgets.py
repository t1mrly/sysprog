from __future__ import annotations

from typing import Iterable, Sequence

import tkinter as tk
from tkinter import ttk

MIB = 1024 * 1024

Column = tuple[str, str, int, str]


def format_mb(size_bytes: int) -> str:
    return f"{size_bytes / MIB:.3f}"


def format_port(port: int | None) -> str:
    """Порт источника; у ICMP портов нет, поэтому выводим прочерк."""
    return "—" if port is None else str(port)


METHOD_LABELS = {"udp": "UDP", "tcp": "TCP", "http": "HTTP", "icmp": "ICMP"}


def format_method(method: str | None) -> str:
    """Отображает внутренний тип пакета как название метода."""
    if method is None:
        return "—"
    return METHOD_LABELS.get(method.lower(), method.upper())


class TrafficList(ttk.Frame):
    """Список IP на основе ttk.Treeview с сохранением выделения при обновлении."""

    def __init__(self, master: tk.Misc, title: str, columns: Sequence[Column]) -> None:
        super().__init__(master)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)

        frame = ttk.LabelFrame(self, text=title, padding=(4, 4))
        frame.grid(row=0, column=0, sticky="nsew")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)

        keys = [column[0] for column in columns]
        self.tree = ttk.Treeview(
            frame,
            columns=keys,
            show="headings",
            selectmode="browse",
        )
        for key, heading, width, anchor in columns:
            self.tree.heading(key, text=heading)
            self.tree.column(key, width=width, anchor=anchor, stretch=True)

        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")

    def selected_ip(self) -> str | None:
        selection = self.tree.selection()
        return selection[0] if selection else None

    def sync(self, rows: Iterable[tuple[str, Sequence[object]]]) -> None:
        desired: dict[str, tuple[str, ...]] = {}
        order: list[str] = []
        for iid, values in rows:
            key = str(iid)
            desired[key] = tuple(str(value) for value in values)
            order.append(key)

        existing = set(self.tree.get_children(""))
        for iid in existing - desired.keys():
            self.tree.delete(iid)

        for iid in order:
            if self.tree.exists(iid):
                self.tree.item(iid, values=desired[iid])
            else:
                self.tree.insert("", "end", iid=iid, values=desired[iid])

        # Стабильный порядок строк без пересоздания элементов.
        for index, iid in enumerate(order):
            self.tree.move(iid, "", index)
