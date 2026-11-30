"""Interactive, single-threaded trace target."""
import os
import socket
import time
import tempfile
from pathlib import Path


def run():
    print(f"Demo PID {os.getpid()}. Select this PID in the audit window.", flush=True)
    while input("Enter to generate events, q to quit: ").lower() != "q":
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample"
            with path.open("xb") as stream:
                stream.write(b"demo")
                stream.flush()
                # Keep the descriptor observable while the tracer resolves its type.
                time.sleep(0.2)
            path = path.rename(path.with_name("renamed"))
            path.unlink()
        with socket.socket() as server, socket.socket() as client:
            server.bind(("127.0.0.1", 0))
            server.listen()
            client.connect(server.getsockname())
            conn, _ = server.accept()
            with conn:
                client.sendall(b"demo")
                conn.recv(4)


if __name__ == "__main__":
    try:
        run()
    except (EOFError, KeyboardInterrupt):
        pass
