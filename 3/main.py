import argparse
import os
import sys
import tkinter as tk
from pathlib import Path

from app.config import AppConfig
from app.controller import AuditController
from app.gui.main_window import MainWindow


def main():
    parser = argparse.ArgumentParser(description="Linux process audit")
    parser.add_argument("--config", type=Path, default=Path(__file__).with_name("config.json"))
    args = parser.parse_args()
    os.umask(0o077)
    try:
        controller = AuditController(AppConfig.load(args.config))
        root = tk.Tk()
        try:
            MainWindow(root, controller)
            root.mainloop()
        finally:
            controller.shutdown()
    except (ValueError, OSError, tk.TclError) as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
