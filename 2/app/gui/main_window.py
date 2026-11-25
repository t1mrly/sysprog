from __future__ import annotations

import os
import sys
import tkinter as tk
from tkinter import messagebox, ttk

from ..controller import TrafficController
from .dialogs import WhitelistDialog
from .widgets import TrafficList, format_mb, format_method, format_port

PROTOCOL_LABELS = {"udp": "UDP", "tcp": "TCP", "http": "HTTP", "icmp": "ICMP"}


class MainWindow:
    def __init__(self, root: tk.Tk, controller: TrafficController) -> None:
        self.root = root
        self.controller = controller
        self.config = controller.config
        self._refresh_job: str | None = None
        self._syncing_selection = False

        root.title("Обнаружение и блокировка подозрительного трафика")
        screen_width = root.winfo_screenwidth()
        screen_height = root.winfo_screenheight()
        width = min(1500, max(960, screen_width - 80))
        height = min(800, max(600, screen_height - 120))
        x = max(0, (screen_width - width) // 2)
        y = max(0, (screen_height - height) // 2)
        root.geometry(f"{width}x{height}+{x}+{y}")
        root.minsize(min(1200, width), min(600, height))
        root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._configure_style()
        self._build_ui()
        self._set_status(self._ready_status())
        self._schedule_refresh()

    def _configure_style(self) -> None:
        style = ttk.Style(self.root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Treeview", rowheight=24)
        style.configure("Treeview.Heading", font=("TkDefaultFont", 9, "bold"))

    def _build_ui(self) -> None:
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(2, weight=1)

        top = ttk.LabelFrame(self.root, text="Настройки", padding=(10, 6))
        top.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 4))
        top.columnconfigure(20, weight=1)

        protocols = ttk.Frame(top)
        protocols.grid(row=0, column=0, sticky="w")
        ttk.Label(protocols, text="Протоколы:").pack(side="left", padx=(0, 6))

        selected = self.controller.selected_protocols
        self._protocol_vars: dict[str, tk.BooleanVar] = {}
        for protocol in ("udp", "tcp", "http", "icmp"):
            variable = tk.BooleanVar(value=protocol in selected)
            self._protocol_vars[protocol] = variable
            ttk.Checkbutton(
                protocols,
                text=PROTOCOL_LABELS[protocol],
                variable=variable,
                command=self._apply_protocols,
            ).pack(side="left", padx=3)

        ttk.Separator(top, orient="vertical").grid(
            row=0, column=1, sticky="ns", padx=10
        )

        self._count_var = tk.StringVar(value=str(self.config.limits.count))
        self._size_var = tk.StringVar(value=_number_text(self.config.limits.size_mb))
        self._window_var = tk.StringVar(
            value=_number_text(self.config.limits.window_seconds)
        )

        ttk.Label(top, text="Лимит запросов:").grid(row=0, column=2, padx=(0, 4))
        count_spin = ttk.Spinbox(
            top,
            from_=1,
            to=10**9,
            increment=1,
            width=9,
            textvariable=self._count_var,
            command=self._apply_limits,
        )
        count_spin.grid(row=0, column=3, padx=(0, 10))
        _bind_apply(count_spin, self._apply_limits)

        ttk.Label(top, text="Лимит размера, МБ:").grid(row=0, column=4, padx=(0, 4))
        size_spin = ttk.Spinbox(
            top,
            from_=0.1,
            to=10**6,
            increment=1,
            width=9,
            textvariable=self._size_var,
            command=self._apply_limits,
        )
        size_spin.grid(row=0, column=5, padx=(0, 10))
        _bind_apply(size_spin, self._apply_limits)

        ttk.Label(top, text="Окно T, сек:").grid(row=0, column=6, padx=(0, 4))
        window_spin = ttk.Spinbox(
            top,
            from_=0.1,
            to=86400,
            increment=1,
            width=8,
            textvariable=self._window_var,
            command=self._apply_limits,
        )
        window_spin.grid(row=0, column=7, padx=(0, 14))
        _bind_apply(window_spin, self._apply_limits)

        ttk.Button(top, text="Старт", command=self._on_start).grid(
            row=0, column=8, padx=(0, 6)
        )
        ttk.Button(top, text="Белый список", command=self._on_whitelist).grid(
            row=0, column=9
        )

        self._status_var = tk.StringVar(value="")
        status = ttk.Label(
            self.root,
            textvariable=self._status_var,
            anchor="w",
            padding=(12, 0),
        )
        status.grid(row=1, column=0, sticky="ew", pady=(0, 2))

        lists = ttk.Frame(self.root)
        lists.grid(row=2, column=0, sticky="nsew", padx=6, pady=(0, 8))
        for column in range(3):
            lists.columnconfigure(column, weight=1, uniform="lists")
            lists.rowconfigure(0, weight=1)

        received_column = self._make_column(lists, 0)
        self.received_list = TrafficList(
            received_column,
            "Получаемые пакеты",
            [
                ("ip", "IP", 120, "w"),
                ("method", "Метод", 70, "center"),
                ("port", "Порт", 60, "center"),
                ("count", "Запросов за T", 90, "center"),
                ("size", "Размер, МБ", 90, "center"),
            ],
        )
        self.received_list.grid(row=0, column=0, sticky="nsew")
        _align_spacer(received_column)

        suspicious_column = self._make_column(lists, 1)
        self.suspicious_list = TrafficList(
            suspicious_column,
            "Подозрительные IP",
            [
                ("ip", "IP", 120, "w"),
                ("method", "Метод", 70, "center"),
                ("port", "Порт", 60, "center"),
                ("max_count", "Макс. запросов", 95, "center"),
                ("max_size", "Макс. размер, МБ", 95, "center"),
            ],
        )
        self.suspicious_list.grid(row=0, column=0, sticky="nsew")
        self._make_action_row(
            suspicious_column, "Заблокировать", self._on_block
        )

        blocked_column = self._make_column(lists, 2)
        self.blocked_list = TrafficList(
            blocked_column,
            "Заблокированные IP",
            [
                ("ip", "IP", 120, "w"),
                ("method", "Метод", 70, "center"),
                ("port", "Порт", 60, "center"),
                ("max_count", "Макс. запросов", 95, "center"),
                ("max_size", "Макс. размер, МБ", 95, "center"),
            ],
        )
        self.blocked_list.grid(row=0, column=0, sticky="nsew")
        self._make_action_row(blocked_column, "Разблокировать", self._on_unblock)

        # Выделение может быть только в одном списке: кнопка под другим
        # списком в этом случае не должна срабатывать на старую строку.
        for widget in (
            self.received_list,
            self.suspicious_list,
            self.blocked_list,
        ):
            widget.tree.bind(
                "<<TreeviewSelect>>",
                lambda _event, source=widget: self._on_list_selected(source),
            )

    def _on_list_selected(self, source: TrafficList) -> None:
        if self._syncing_selection or not source.tree.selection():
            return
        self._syncing_selection = True
        try:
            for widget in (
                self.received_list,
                self.suspicious_list,
                self.blocked_list,
            ):
                if widget is source:
                    continue
                selection = widget.tree.selection()
                if selection:
                    widget.tree.selection_remove(*selection)
        finally:
            self._syncing_selection = False

    def _make_column(self, parent: tk.Misc, index: int) -> ttk.Frame:
        column = ttk.Frame(parent)
        column.grid(row=0, column=index, sticky="nsew", padx=4, pady=2)
        column.columnconfigure(0, weight=1)
        column.rowconfigure(0, weight=1)
        return column

    def _make_action_row(
        self,
        parent: ttk.Frame,
        text: str,
        command: object,
    ) -> None:
        row = ttk.Frame(parent)
        row.grid(row=1, column=0, sticky="ew", pady=(6, 0))
        ttk.Button(row, text=text, command=command).pack(side="right")

    def _schedule_refresh(self) -> None:
        self._refresh_job = self.root.after(self.config.ui.refresh_ms, self._refresh)

    def _refresh(self) -> None:
        self._refresh_job = None
        try:
            received = self.controller.received_rows()
            self.received_list.sync(
                (
                    row.ip,
                    (
                        row.ip,
                        format_method(row.method),
                        format_port(row.port),
                        row.count,
                        format_mb(row.bytes),
                    ),
                )
                for row in received
            )

            suspicious = self.controller.suspicious_rows()
            self.suspicious_list.sync(
                (
                    row.ip,
                    (
                        row.ip,
                        format_method(row.method),
                        format_port(row.port),
                        row.max_count,
                        format_mb(row.max_bytes),
                    ),
                )
                for row in suspicious
            )

            blocked = self.controller.blocked_rows()
            self.blocked_list.sync(
                (
                    entry.ip,
                    (
                        entry.ip,
                        format_method(entry.method),
                        format_port(entry.port),
                        entry.max_count,
                        format_mb(entry.max_bytes),
                    ),
                )
                for entry in blocked
            )

            if self.controller.last_capture_error is not None:
                self._set_status(
                    f"Ошибка захвата: {self.controller.last_capture_error}"
                )
        except Exception as exc:  # GUI не должен умирать из-за одного обновления
            print(f"Ошибка обновления интерфейса: {exc}", file=sys.stderr)
        finally:
            if self.root.winfo_exists():
                self._schedule_refresh()

    def _refresh_now(self) -> None:
        if self._refresh_job is not None:
            self.root.after_cancel(self._refresh_job)
            self._refresh_job = None
        self._refresh()

    def _apply_protocols(self) -> None:
        selected = {
            protocol
            for protocol, variable in self._protocol_vars.items()
            if variable.get()
        }
        self.controller.set_protocols(selected)
        if self.controller.running:
            self._set_status(self._running_status())

    def _apply_limits(self, show_error: bool = False) -> bool:
        try:
            count = int(self._count_var.get().strip())
            size_mb = float(self._size_var.get().strip().replace(",", "."))
            window = float(self._window_var.get().strip().replace(",", "."))
        except ValueError:
            if show_error:
                messagebox.showerror(
                    "Некорректные настройки",
                    "Лимит запросов должен быть целым, а размер и T — числами.",
                    parent=self.root,
                )
            return False

        if count <= 0 or size_mb <= 0 or window <= 0:
            if show_error:
                messagebox.showerror(
                    "Некорректные настройки",
                    "Все значения должны быть больше нуля.",
                    parent=self.root,
                )
            return False

        self.config.limits.count = count
        self.config.limits.size_mb = size_mb
        self.config.limits.window_seconds = window
        self.controller.set_limits(count, size_mb, window)
        return True

    def _on_start(self) -> None:
        if not self._apply_limits(show_error=True):
            return
        self._apply_protocols()

        if _effective_uid() != 0:
            messagebox.showwarning(
                "Нужны права root",
                "Захват пакетов и iptables требуют прав root.\n"
                "Запустите приложение через sudo, например:\n\n"
                "sudo .venv/bin/python main.py",
                parent=self.root,
            )
            return

        try:
            self.controller.start()
        except Exception as exc:
            messagebox.showerror(
                "Не удалось запустить захват",
                str(exc),
                parent=self.root,
            )
            self._set_status("Захват не запущен")
            return

        self._set_status(self._running_status())
        self._refresh_now()

    def _on_block(self) -> None:
        ip = self.suspicious_list.selected_ip()
        if ip is None:
            return
        try:
            self.controller.block(ip)
        except Exception as exc:
            messagebox.showerror("Ошибка блокировки", str(exc), parent=self.root)
            return
        self._refresh_now()

    def _on_unblock(self) -> None:
        ip = self.blocked_list.selected_ip()
        if ip is None:
            return
        try:
            self.controller.unblock(ip)
        except Exception as exc:
            messagebox.showerror("Ошибка разблокировки", str(exc), parent=self.root)
            return
        self._refresh_now()

    def _on_whitelist(self) -> None:
        dialog = WhitelistDialog(self.root, self.controller)
        self.root.wait_window(dialog)
        self._refresh_now()

    def _set_status(self, text: str) -> None:
        self._status_var.set(text)

    def _ready_status(self) -> str:
        if _effective_uid() != 0:
            return (
                "Ожидание запуска. Внимание: приложение запущено без root — "
                "захват и блокировка будут недоступны."
            )
        return "Ожидание запуска. Нажмите «Старт»."

    def _running_status(self) -> str:
        protocols = ", ".join(
            PROTOCOL_LABELS[item]
            for item in ("udp", "tcp", "http", "icmp")
            if item in self.controller.selected_protocols
        )
        return (
            f"Захват запущен | интерфейс: {self.config.network.interface} | "
            f"протоколы: {protocols or 'нет'}"
        )

    def _on_close(self) -> None:
        if self._refresh_job is not None:
            try:
                self.root.after_cancel(self._refresh_job)
            except tk.TclError:
                pass
            self._refresh_job = None
        try:
            self.controller.shutdown()
        except Exception as exc:  # pragma: no cover - best effort при выходе
            print(f"Ошибка при завершении: {exc}", file=sys.stderr)
        self.root.destroy()


def _bind_apply(widget: ttk.Spinbox, callback: object) -> None:
    widget.bind("<FocusOut>", lambda _event: callback())
    widget.bind("<Return>", lambda _event: callback())


def _align_spacer(parent: ttk.Frame) -> None:
    spacer = ttk.Frame(parent, height=34)
    spacer.grid(row=1, column=0, sticky="ew", pady=(6, 0))
    spacer.grid_propagate(False)


def _number_text(value: float) -> str:
    if float(value).is_integer():
        return str(int(value))
    return f"{value:g}"


def _effective_uid() -> int:
    getter = getattr(os, "geteuid", None)
    return getter() if getter is not None else 0
