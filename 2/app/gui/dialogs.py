from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk

from ..controller import TrafficController


class AddIpDialog(tk.Toplevel):
    """Маленькое модальное окно ввода IP/домена."""

    def __init__(self, parent: tk.Misc, title: str = "Добавить IP") -> None:
        super().__init__(parent)
        self.result: str | None = None

        self.title(title)
        self.resizable(False, False)
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self._cancel)

        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)

        ttk.Label(body, text="IP-адрес или домен:").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 6)
        )
        self._entry = ttk.Entry(body, width=34)
        self._entry.grid(row=1, column=0, columnspan=2, sticky="ew")

        buttons = ttk.Frame(body)
        buttons.grid(row=2, column=0, columnspan=2, sticky="e", pady=(12, 0))
        ttk.Button(buttons, text="Подтвердить", command=self._confirm).pack(
            side="right", padx=(6, 0)
        )
        ttk.Button(buttons, text="Отмена", command=self._cancel).pack(side="right")

        self.bind("<Return>", lambda _event: self._confirm())
        self.bind("<Escape>", lambda _event: self._cancel())

        self.grab_set()
        self._entry.focus_set()
        self._center_over_parent(parent)

    def _confirm(self) -> None:
        value = self._entry.get().strip()
        if not value:
            messagebox.showwarning(
                "Пустое значение",
                "Введите IP-адрес или домен.",
                parent=self,
            )
            return
        self.result = value
        self._close()

    def _cancel(self) -> None:
        self.result = None
        self._close()

    def _close(self) -> None:
        try:
            self.grab_release()
        except tk.TclError:
            pass
        self.destroy()

    def _center_over_parent(self, parent: tk.Misc) -> None:
        self.update_idletasks()
        try:
            parent_x = parent.winfo_rootx()
            parent_y = parent.winfo_rooty()
            parent_w = parent.winfo_width()
            parent_h = parent.winfo_height()
            width = self.winfo_width()
            height = self.winfo_height()
            x = parent_x + max(0, (parent_w - width) // 2)
            y = parent_y + max(0, (parent_h - height) // 2)
            self.geometry(f"+{x}+{y}")
        except tk.TclError:
            pass


class WhitelistDialog(tk.Toplevel):
    """Модальное окно белого списка: добавление и удаление записей."""

    def __init__(self, parent: tk.Misc, controller: TrafficController) -> None:
        super().__init__(parent)
        self._controller = controller

        self.title("Белый список")
        self.geometry("420x360")
        self.minsize(360, 280)
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self._close)

        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(1, weight=1)

        ttk.Label(
            body,
            text="IP-адреса и домены, которые не считаются подозрительными:",
        ).grid(row=0, column=0, sticky="w", pady=(0, 6))

        list_frame = ttk.Frame(body)
        list_frame.grid(row=1, column=0, sticky="nsew")
        list_frame.columnconfigure(0, weight=1)
        list_frame.rowconfigure(0, weight=1)

        self._listbox = tk.Listbox(
            list_frame,
            selectmode=tk.SINGLE,
            exportselection=False,
            activestyle="none",
        )
        scrollbar = ttk.Scrollbar(
            list_frame, orient="vertical", command=self._listbox.yview
        )
        self._listbox.configure(yscrollcommand=scrollbar.set)
        self._listbox.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")

        buttons = ttk.Frame(body)
        buttons.grid(row=2, column=0, sticky="ew", pady=(10, 0))
        ttk.Button(buttons, text="Добавить", command=self._add).pack(side="left")
        ttk.Button(buttons, text="Удалить", command=self._remove).pack(
            side="left", padx=(6, 0)
        )
        ttk.Button(buttons, text="Закрыть", command=self._close).pack(side="right")

        self._refresh()
        self.grab_set()
        self._listbox.focus_set()

    def _refresh(self) -> None:
        self._listbox.delete(0, tk.END)
        for entry in self._controller.whitelist_entries:
            self._listbox.insert(tk.END, entry)

    def _add(self) -> None:
        dialog = AddIpDialog(self, "Добавить в белый список")
        self.wait_window(dialog)
        # Дочерний диалог снимает grab при закрытии; возвращаем модальность.
        try:
            self.grab_set()
        except tk.TclError:
            pass
        self._listbox.focus_set()
        if dialog.result:
            self._controller.add_whitelist(dialog.result)
            self._refresh()

    def _remove(self) -> None:
        selection = self._listbox.curselection()
        if not selection:
            return
        entry = self._listbox.get(selection[0])
        self._controller.remove_whitelist(entry)
        self._refresh()

    def _close(self) -> None:
        try:
            self.grab_release()
        except tk.TclError:
            pass
        self.destroy()
