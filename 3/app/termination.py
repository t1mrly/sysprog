import os
import psutil


def terminate(proc, force=False):
    if proc.pid in (1, os.getpid()):
        raise ValueError("This process is protected.")
    target = psutil.Process(proc.pid)
    if target.create_time() != proc.process_create_time:
        raise ValueError("Selected process exited and PID was reused.")
    if target.status() == psutil.STATUS_ZOMBIE:
        raise ValueError("Process has already exited.")
    if force:
        target.kill()
    else:
        target.terminate()
    target.wait(timeout=3)
