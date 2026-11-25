from __future__ import annotations

import ipaddress
import subprocess
from typing import Callable, Sequence

CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


class FirewallError(RuntimeError):
    """Ошибка выполнения iptables"""


class Firewall:
    """Блокировка входящего трафика через iptables"""

    def __init__(
        self,
        binary: str = "iptables",
        chain: str = "INPUT",
        dry_run: bool = False,
        runner: CommandRunner | None = None,
    ) -> None:
        self._binary = binary
        self._chain = chain
        self._dry_run = dry_run
        self._runner = runner or self._default_runner
        self.commands: list[tuple[str, str]] = []

    def block(self, ip: str) -> None:
        ip = _validate_ipv4(ip)
        if self._dry_run:
            self.commands.append(("block", ip))
            return
        if self._exists(ip):
            return
        self._run(("-I", self._chain, "-s", ip, "-j", "DROP"), "заблокировать", ip)

    def unblock(self, ip: str) -> bool:
        ip = _validate_ipv4(ip)
        if self._dry_run:
            self.commands.append(("unblock", ip))
            return True
        if not self._exists(ip):
            return False
        self._run(("-D", self._chain, "-s", ip, "-j", "DROP"), "разблокировать", ip)
        return True

    def is_blocked(self, ip: str) -> bool:
        ip = _validate_ipv4(ip)
        if self._dry_run:
            return any(action == "block" and value == ip for action, value in self.commands)
        return self._exists(ip)

    def _exists(self, ip: str) -> bool:
        result = self._call(("-C", self._chain, "-s", ip, "-j", "DROP"))
        if result.returncode == 0:
            return True
        if result.returncode == 1:
            return False
        details = (result.stderr or result.stdout or "").strip()
        raise FirewallError(
            f"Не удалось проверить правило iptables для IP {ip}"
            + (f": {details}" if details else "")
        )

    def _run(self, args: tuple[str, ...], action: str, ip: str) -> None:
        result = self._call(args)
        if result.returncode != 0:
            details = (result.stderr or result.stdout or "").strip()
            raise FirewallError(
                f"Не удалось {action} IP {ip} через iptables"
                + (f": {details}" if details else "")
            )

    def _call(self, args: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
        command = [self._binary, "-w", *args]
        try:
            return self._runner(command)
        except FileNotFoundError as exc:
            raise FirewallError(
                f"Команда {self._binary} не найдена. Установите iptables."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise FirewallError("iptables не ответил за отведённое время") from exc

    @staticmethod
    def _default_runner(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            list(command),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )


def _validate_ipv4(ip: str) -> str:
    try:
        address = ipaddress.ip_address((ip or "").strip())
    except ValueError as exc:
        raise FirewallError(f"Некорректный IP-адрес: {ip!r}") from exc
    if address.version != 4:
        raise FirewallError(f"Поддерживаются только IPv4-адреса: {ip!r}")
    return str(address)
