"""Controlled authentication audit runner for local 127.0.0.1 lab fixtures.

Tests FTP, HTTP login form, and SMB-style authentication endpoints against
short educational wordlists and validates defense controls (lockout, CSRF,
and enumeration protection).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import socket
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, OpenerDirector, Request, build_opener

from lab_servers import DvwaLabServer, FtpLabServer, LOCAL_HOST, SmbLabServer


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


@dataclass
class AuditResult:
    scenario: str
    mode: str
    attempts: int
    findings: list[tuple[str, str]]
    blocked_events: int
    enumerated_users: list[str]
    elapsed_seconds: float
    transcript: list[str]


def load_lines(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _recv_line(sock: socket.socket) -> str:
    data = b""
    while not data.endswith(b"\n"):
        chunk = sock.recv(1024)
        if not chunk:
            break
        data += chunk
    return data.decode("utf-8", errors="ignore").strip()


def audit_ftp(
    host: str, port: int, users: list[str], passwords: list[str], mode: str
) -> AuditResult:
    start = time.monotonic()
    findings: list[tuple[str, str]] = []
    blocked = 0
    attempts = 0
    transcript: list[str] = [
        f"# Medusa equivalent: medusa -h {host} -n {port} -U wordlists/users.txt -P wordlists/passwords.txt -M ftp -t 1"
    ]

    for user in users:
        for password in passwords:
            attempts += 1
            with socket.create_connection((host, port), timeout=5.0) as conn:
                _recv_line(conn)  # 220 banner
                conn.sendall(f"USER {user}\r\n".encode("utf-8"))
                _recv_line(conn)  # 331
                conn.sendall(f"PASS {password}\r\n".encode("utf-8"))
                resp = _recv_line(conn)
                if resp.startswith("230"):
                    findings.append((user, password))
                    transcript.append(f"[SUCCESS] ACCOUNT FOUND: [ftp] Host: {host}:{port} User: {user} Password: {password}")
                    break
                if resp.startswith("421"):
                    blocked += 1
                    transcript.append(f"[BLOCKED] User: {user} -> {resp}")
                    break
                transcript.append(f"[TRY] User: {user} | Pass: {password} -> {resp}")

    return AuditResult(
        scenario="FTP Credential Audit",
        mode=mode,
        attempts=attempts,
        findings=findings,
        blocked_events=blocked,
        enumerated_users=[],
        elapsed_seconds=round(time.monotonic() - start, 3),
        transcript=transcript,
    )


def audit_http_form(
    host: str, port: int, user: str, passwords: list[str], mode: str
) -> AuditResult:
    start = time.monotonic()
    findings: list[tuple[str, str]] = []
    blocked = 0
    attempts = 0
    opener: OpenerDirector = build_opener(_NoRedirectHandler())
    base_url = f"http://{host}:{port}/login.php"
    transcript: list[str] = [
        f'# Medusa equivalent: medusa -h {host} -n {port} -u {user} -P wordlists/passwords.txt -M http -m DIR:/login.php -m FORM:"username=^USER^&password=^PASS^&Login=Login" -m DENY-SIGNAL:"Login failed"'
    ]

    for password in passwords:
        attempts += 1
        form_data = urlencode(
            {"username": user, "password": password, "Login": "Login"}
        ).encode("utf-8")
        req = Request(
            base_url,
            data=form_data,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        try:
            with opener.open(req, timeout=5.0) as resp:
                status = resp.status
                body = resp.read().decode("utf-8", errors="ignore")
        except HTTPError as err:
            status = err.code
            body = err.read().decode("utf-8", errors="ignore")

        if status == 302:
            findings.append((user, password))
            transcript.append(
                f"[SUCCESS] ACCOUNT FOUND: [http] Host: {host}:{port} User: {user} Password: {password} (HTTP 302 -> /index.php)"
            )
            break
        if status in (403, 429):
            blocked += 1
            transcript.append(f"[BLOCKED] HTTP {status} for User: {user} -> {body.strip()}")
            break
        transcript.append(f"[TRY] HTTP {status} User: {user} | Pass: {password} -> Login failed")

    return AuditResult(
        scenario="DVWA Web Form Audit",
        mode=mode,
        attempts=attempts,
        findings=findings,
        blocked_events=blocked,
        enumerated_users=[],
        elapsed_seconds=round(time.monotonic() - start, 3),
        transcript=transcript,
    )


def audit_smb_spray(
    host: str, port: int, users: list[str], spray_passwords: list[str], mode: str
) -> AuditResult:
    start = time.monotonic()
    findings: list[tuple[str, str]] = []
    enumerated: list[str] = []
    blocked = 0
    attempts = 0
    transcript: list[str] = [
        f"# Medusa equivalent: medusa -h {host} -n {port} -U wordlists/users.txt -p <PASS> -M smbnt"
    ]

    with socket.create_connection((host, port), timeout=5.0) as conn:
        _recv_line(conn)  # SMB-LAB READY
        for user in users:
            conn.sendall(f"ENUM {user}\n".encode("utf-8"))
            resp = _recv_line(conn)
            if resp == "USER_EXISTS":
                enumerated.append(user)
                transcript.append(f"[ENUM] Valid user confirmed: {user}")
            elif resp == "ENUM_DISABLED":
                transcript.append(f"[ENUM-BLOCKED] Enumeration disabled for probe: {user}")

        target_users = enumerated if enumerated else users
        for password in spray_passwords:
            transcript.append(f"[SPRAY-ROUND] Testing single password across {len(target_users)} users: {password}")
            for user in target_users:
                attempts += 1
                conn.sendall(f"AUTH {user} {password}\n".encode("utf-8"))
                resp = _recv_line(conn)
                if resp == "AUTH_OK":
                    findings.append((user, password))
                    transcript.append(f"[SUCCESS] ACCOUNT FOUND: [smb] User: {user} Password: {password}")
                elif resp == "ACCOUNT_LOCKED":
                    blocked += 1
                    transcript.append(f"[BLOCKED] Account locked for {user}")
                else:
                    transcript.append(f"[TRY] User: {user} | Pass: {password} -> {resp}")

    return AuditResult(
        scenario="SMB Enumeration & Password Spraying",
        mode=mode,
        attempts=attempts,
        findings=findings,
        blocked_events=blocked,
        enumerated_users=enumerated,
        elapsed_seconds=round(time.monotonic() - start, 3),
        transcript=transcript,
    )


def format_report(result: AuditResult) -> str:
    lines = [
        "=" * 72,
        f"Scenario : {result.scenario} ({result.mode})",
        f"Attempts : {result.attempts} | Findings: {len(result.findings)} | Blocked: {result.blocked_events} | Time: {result.elapsed_seconds}s",
    ]
    if result.enumerated_users:
        lines.append(f"Enumerated Users: {', '.join(result.enumerated_users)}")
    lines.append("-" * 72)
    lines.extend(result.transcript)
    lines.append("=" * 72)
    return "\n".join(lines)


def run_all_scenarios(project_root: Path) -> None:
    users = load_lines(project_root / "wordlists" / "users.txt")
    passwords = load_lines(project_root / "wordlists" / "passwords.txt")
    spray_passwords = load_lines(project_root / "wordlists" / "spray_passwords.txt")
    logs_dir = project_root / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    # 1. Vulnerable mode runs
    ftp_vuln = FtpLabServer(port=0, mitigated=False)
    dvwa_vuln = DvwaLabServer(port=0, mitigated=False)
    smb_vuln = SmbLabServer(port=0, mitigated=False)
    ftp_port = ftp_vuln.start()
    http_port = dvwa_vuln.start()
    smb_port = smb_vuln.start()
    try:
        ftp_res = audit_ftp(LOCAL_HOST, ftp_port, users, passwords, "VULNERABLE")
        http_res = audit_http_form(LOCAL_HOST, http_port, "admin", passwords, "VULNERABLE")
        smb_res = audit_smb_spray(LOCAL_HOST, smb_port, users, spray_passwords, "VULNERABLE")
    finally:
        ftp_vuln.stop()
        dvwa_vuln.stop()
        smb_vuln.stop()

    (logs_dir / "01_ftp_audit.log").write_text(format_report(ftp_res) + "\n", encoding="utf-8")
    (logs_dir / "02_dvwa_web_audit.log").write_text(format_report(http_res) + "\n", encoding="utf-8")
    (logs_dir / "03_smb_spraying.log").write_text(format_report(smb_res) + "\n", encoding="utf-8")

    # 2. Mitigated mode validation
    ftp_mit = FtpLabServer(port=0, mitigated=True)
    dvwa_mit = DvwaLabServer(port=0, mitigated=True)
    smb_mit = SmbLabServer(port=0, mitigated=True)
    ftp_mport = ftp_mit.start()
    http_mport = dvwa_mit.start()
    smb_mport = smb_mit.start()
    try:
        ftp_mres = audit_ftp(LOCAL_HOST, ftp_mport, ["msfadmin"], passwords, "MITIGATED")
        http_mres = audit_http_form(LOCAL_HOST, http_mport, "admin", passwords, "MITIGATED")
        smb_mres = audit_smb_spray(LOCAL_HOST, smb_mport, users, spray_passwords, "MITIGATED")
    finally:
        ftp_mit.stop()
        dvwa_mit.stop()
        smb_mit.stop()

    mitigation_log = "\n\n".join(
        [format_report(ftp_mres), format_report(http_mres), format_report(smb_mres)]
    )
    (logs_dir / "04_mitigation_validation.log").write_text(mitigation_log + "\n", encoding="utf-8")

    for res in (ftp_res, http_res, smb_res, ftp_mres, http_mres, smb_mres):
        print(
            f"[{res.mode}] {res.scenario}: attempts={res.attempts}, "
            f"findings={res.findings}, blocked={res.blocked_events}, time={res.elapsed_seconds}s"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run local authentication audit scenarios.")
    parser.add_argument(
        "--run-all",
        action="store_true",
        help="Run vulnerable and mitigated simulations and save logs under logs/",
    )
    args = parser.parse_args()
    project_root = Path(__file__).resolve().parent.parent
    if args.run_all:
        run_all_scenarios(project_root)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
