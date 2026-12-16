"""Local isolated lab servers (127.0.0.1) simulating FTP, DVWA HTTP login, and SMB auth.

Designed for controlled brute-force and mitigation testing without requiring VMs.
Uses only the Python 3.12 standard library.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import secrets
import socket
import threading
import time
from urllib.parse import parse_qs


LOCAL_HOST = "127.0.0.1"


@dataclass
class DefenseState:
    """Tracks failed login attempts and lockouts for mitigated mode."""

    mitigated: bool = False
    max_failures: int = 3
    lockout_seconds: float = 30.0
    failures: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    locked_until: dict[str, float] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def is_locked(self, key: str) -> bool:
        if not self.mitigated:
            return False
        with self.lock:
            until = self.locked_until.get(key, 0.0)
            if time.monotonic() < until:
                return True
            if key in self.locked_until:
                del self.locked_until[key]
                self.failures[key] = 0
            return False

    def record_failure(self, key: str) -> bool:
        """Records a failed login; returns True if the account is now locked."""
        if not self.mitigated:
            return False
        time.sleep(0.05)  # Rate-limit slowdown
        with self.lock:
            self.failures[key] += 1
            if self.failures[key] >= self.max_failures:
                self.locked_until[key] = time.monotonic() + self.lockout_seconds
                return True
            return False

    def record_success(self, key: str) -> None:
        if not self.mitigated:
            return
        with self.lock:
            self.failures.pop(key, None)
            self.locked_until.pop(key, None)


class FtpLabServer:
    """Minimal FTP server simulator supporting USER/PASS/SYST/PWD/QUIT."""

    CREDENTIALS = {
        "msfadmin": "msfadmin",
        "user": "user",
        "postgres": "postgres",
    }

    def __init__(self, port: int = 2121, mitigated: bool = False) -> None:
        self.port = port
        self.defense = DefenseState(mitigated=mitigated)
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((LOCAL_HOST, self.port))
        self._sock.listen(32)
        self._sock.settimeout(0.5)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: socket.socket) -> None:
        current_user = ""
        with conn:
            conn.settimeout(5.0)
            conn.sendall(b"220 (vsFTPd 2.3.4 - Lab Simulator)\r\n")
            buffer = b""
            while not self._stop_event.is_set():
                try:
                    chunk = conn.recv(1024)
                except (socket.timeout, OSError):
                    break
                if not chunk:
                    break
                buffer += chunk
                while b"\n" in buffer:
                    line_bytes, buffer = buffer.split(b"\n", 1)
                    line = line_bytes.decode("utf-8", errors="ignore").strip()
                    if not line:
                        continue
                    cmd, _, arg = line.partition(" ")
                    cmd = cmd.upper()
                    if cmd == "USER":
                        current_user = arg.strip()
                        conn.sendall(b"331 Please specify the password.\r\n")
                    elif cmd == "PASS":
                        password = arg.strip()
                        if self.defense.is_locked(current_user):
                            conn.sendall(
                                b"421 Too many failed login attempts. Account locked.\r\n"
                            )
                            return
                        if self.CREDENTIALS.get(current_user) == password:
                            self.defense.record_success(current_user)
                            conn.sendall(b"230 Login successful.\r\n")
                        else:
                            locked = self.defense.record_failure(current_user)
                            if locked:
                                conn.sendall(
                                    b"421 Account temporarily locked after repeated failures.\r\n"
                                )
                                return
                            conn.sendall(b"530 Login incorrect.\r\n")
                    elif cmd == "SYST":
                        conn.sendall(b"215 UNIX Type: L8\r\n")
                    elif cmd == "PWD":
                        conn.sendall(b'257 "/home/lab" is the current directory\r\n')
                    elif cmd == "QUIT":
                        conn.sendall(b"221 Goodbye.\r\n")
                        return
                    else:
                        conn.sendall(b"500 Unknown command.\r\n")


class DvwaLabServer:
    """Minimal DVWA-style HTTP login form server."""

    CREDENTIALS = {
        "admin": "password",
        "caroline": "P@ssw0rd!",
    }

    def __init__(self, port: int = 8080, mitigated: bool = False) -> None:
        self.port = port
        self.defense = DefenseState(mitigated=mitigated)
        self.valid_tokens: set[str] = set()
        self.token_lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return  # Suppress noisy stderr logging during simulations

            def _send_html(self, status: int, body: str, extra_headers: dict[str, str] | None = None) -> None:
                payload = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                if extra_headers:
                    for key, value in extra_headers.items():
                        self.send_header(key, value)
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self) -> None:
                if self.path.startswith("/index.php"):
                    self._send_html(200, "<h1>DVWA Lab - Authenticated</h1><p>Welcome to DVWA.</p>")
                    return
                token_field = ""
                if parent.defense.mitigated:
                    token = secrets.token_hex(16)
                    with parent.token_lock:
                        parent.valid_tokens.add(token)
                    token_field = f'<input type="hidden" name="user_token" value="{token}">'
                html = (
                    "<html><body><h1>DVWA Login (Lab Simulator)</h1>"
                    '<form action="/login.php" method="POST">'
                    '<input type="text" name="username">'
                    '<input type="password" name="password">'
                    f"{token_field}"
                    '<input type="submit" name="Login" value="Login">'
                    "</form></body></html>"
                )
                self._send_html(200, html, {"Set-Cookie": "PHPSESSID=lab-session-01; Path=/"})

            def do_POST(self) -> None:
                if not self.path.startswith("/login.php"):
                    self._send_html(404, "Not Found")
                    return
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length).decode("utf-8", errors="ignore")
                form = parse_qs(raw_body)
                username = form.get("username", [""])[0]
                password = form.get("password", [""])[0]

                if parent.defense.mitigated:
                    token = form.get("user_token", [""])[0]
                    with parent.token_lock:
                        if token not in parent.valid_tokens:
                            self._send_html(403, "CSRF token validation failed")
                            return
                        parent.valid_tokens.remove(token)

                if parent.defense.is_locked(username):
                    self._send_html(429, "Account locked due to multiple failed attempts")
                    return

                if parent.CREDENTIALS.get(username) == password:
                    parent.defense.record_success(username)
                    self.send_response(302)
                    self.send_header("Location", "/index.php")
                    self.send_header("Set-Cookie", "PHPSESSID=auth-ok; Path=/")
                    self.end_headers()
                    return

                locked = parent.defense.record_failure(username)
                if locked:
                    self._send_html(429, "Account locked due to multiple failed attempts")
                else:
                    self._send_html(200, "<p>Login failed</p>")

        self._httpd = ThreadingHTTPServer((LOCAL_HOST, self.port), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread:
            self._thread.join(timeout=2.0)


class SmbLabServer:
    """Simulated SMB-style user enumeration and password authentication service."""

    USERS = {"admin", "msfadmin", "caroline", "support", "backup"}
    CREDENTIALS = {
        "admin": "P@ssw0rd!",
        "caroline": "Welcome2026!",
        "support": "Welcome2026!",
        "backup": "Winter2026!",
    }

    def __init__(self, port: int = 4455, mitigated: bool = False) -> None:
        self.port = port
        self.defense = DefenseState(mitigated=mitigated)
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((LOCAL_HOST, self.port))
        self._sock.listen(32)
        self._sock.settimeout(0.5)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(5.0)
            conn.sendall(b"SMB-LAB 1.0 READY\n")
            buffer = b""
            while not self._stop_event.is_set():
                try:
                    chunk = conn.recv(1024)
                except (socket.timeout, OSError):
                    break
                if not chunk:
                    break
                buffer += chunk
                while b"\n" in buffer:
                    line_bytes, buffer = buffer.split(b"\n", 1)
                    parts = line_bytes.decode("utf-8", errors="ignore").strip().split()
                    if not parts:
                        continue
                    op = parts[0].upper()
                    if op == "ENUM" and len(parts) >= 2:
                        if self.defense.mitigated:
                            conn.sendall(b"ENUM_DISABLED\n")
                        elif parts[1] in self.USERS:
                            conn.sendall(b"USER_EXISTS\n")
                        else:
                            conn.sendall(b"USER_NOT_FOUND\n")
                    elif op == "AUTH" and len(parts) >= 3:
                        username, password = parts[1], parts[2]
                        if self.defense.is_locked(username):
                            conn.sendall(b"ACCOUNT_LOCKED\n")
                            continue
                        if self.CREDENTIALS.get(username) == password:
                            self.defense.record_success(username)
                            conn.sendall(b"AUTH_OK\n")
                        else:
                            locked = self.defense.record_failure(username)
                            conn.sendall(b"ACCOUNT_LOCKED\n" if locked else b"AUTH_FAIL\n")
                    elif op == "QUIT":
                        conn.sendall(b"BYE\n")
                        return
                    else:
                        conn.sendall(b"ERR_SYNTAX\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Start isolated local lab target servers.")
    parser.add_argument("--ftp-port", type=int, default=2121)
    parser.add_argument("--http-port", type=int, default=8080)
    parser.add_argument("--smb-port", type=int, default=4455)
    parser.add_argument("--mitigated", action="store_true", help="Enable security mitigations")
    args = parser.parse_args()

    ftp = FtpLabServer(port=args.ftp_port, mitigated=args.mitigated)
    dvwa = DvwaLabServer(port=args.http_port, mitigated=args.mitigated)
    smb = SmbLabServer(port=args.smb_port, mitigated=args.mitigated)

    ftp_port = ftp.start()
    http_port = dvwa.start()
    smb_port = smb.start()
    mode = "MITIGATED" if args.mitigated else "VULNERABLE"
    print(f"[{mode}] Lab servers running on {LOCAL_HOST}: FTP={ftp_port}, DVWA={http_port}, SMB={smb_port}")
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("\nStopping lab servers...")
    finally:
        ftp.stop()
        dvwa.stop()
        smb.stop()


if __name__ == "__main__":
    main()
