#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
import tkinter as tk
from pathlib import Path
from tkinter import messagebox

from app.config import AppConfig, ConfigError
from app.controller import TrafficController
from app.gui.main_window import MainWindow

DEFAULT_CONFIG = Path(__file__).resolve().parent / "config.json"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Обнаружение и блокировка подозрительного сетевого трафика"
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG),
        help="путь к config.json (по умолчанию рядом с main.py)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    try:
        config = AppConfig.load(args.config)
    except ConfigError as exc:
        _show_fatal_error("Ошибка конфигурации", str(exc))
        return 2

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"Не удалось запустить графический интерфейс: {exc}", file=sys.stderr)
        return 1

    controller = TrafficController(config)
    MainWindow(root, controller)
    try:
        root.mainloop()
    finally:
        # Повторный shutdown безопасен и страхует от выхода по исключению.
        controller.shutdown()
    return 0


def _show_fatal_error(title: str, message: str) -> None:
    print(f"{title}: {message}", file=sys.stderr)
    try:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror(title, message)
        root.destroy()
    except tk.TclError:
        pass


if __name__ == "__main__":
    raise SystemExit(main())
