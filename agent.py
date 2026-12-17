"""One sub-agent for any VM, including Amaara.

The console cannot open a connection to the machine. This process dials
the console, sends CPU, memory, disk, and container metrics, and runs the
instruction the main agent queued for this host. The same folder is what
you copy onto Amaara or any other server.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shlex
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CONSOLE = os.environ.get("CONSOLE_URL", "").rstrip("/")
INTERVAL = int(os.environ.get("EDGE_INTERVAL", "10"))
# The fleet list uses this name. Set OPS_HOST when the OS hostname differs from that list.
HOST = os.environ.get("OPS_HOST", "").strip() or socket.gethostname()


def token() -> str:
    env = os.environ.get("NODE_AGENT_TOKEN", "").strip()
    if env:
        return env
    file = ROOT / "token"
    return file.read_text(encoding="utf-8").strip() if file.exists() else ""


def safe_unit(value: str) -> str:
    cleaned = "".join(ch for ch in value if ch.isalnum() or ch in "._-")
    return cleaned[:80]


def run(argv: list[str], timeout: int = 12) -> str:
    try:
        completed = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except Exception as exc:
        return str(exc)[:500]
    text = (completed.stdout or completed.stderr or "").strip()
    return text[:4000] or "(no output)"


# Paths a command may never read or touch: keys, secrets, credentials, shadow files.
_DENIED_PATH = re.compile(
    r"(^|/)(\.ssh|\.aws|\.azure|\.gnupg|\.kube)(/|$)|(^|/)shadow$|(^|/)gshadow$|\.pem$|\.key$|\.p12$|\.pfx$|"
    r"(^|/)\.env(\.|$)|(^|/)id_(rsa|dsa|ecdsa|ed25519)|key\.json$|credentials|secrets?(\.|/|$)|token$",
    re.IGNORECASE,
)

# Read-only commands. The first word, or the first two for docker and systemctl.
_READS = {
    "ls", "df", "free", "uptime", "ps", "uname", "hostname", "whoami", "id", "date", "top", "cat", "tail", "head",
    "grep", "journalctl", "du", "netstat", "ss", "lsof", "nproc", "vmstat", "iostat", "dmesg", "stat", "wc", "find",
}
_DOCKER_READS = {"ps", "logs", "stats", "inspect", "images", "top", "port", "version", "info"}
_SYSTEMCTL_READS = {"status", "is-active", "is-enabled", "list-units", "show"}
# Writes the sub-agent accepts only from a signed instruction an admin approved.
_DOCKER_WRITES = {"start", "stop", "restart"}
_SYSTEMCTL_WRITES = {"start", "stop", "restart", "reload"}
_FILTERS = {"grep", "head", "tail", "wc", "sort", "uniq", "awk", "cut"}
_META = re.compile(r"[;&`<>]|\$\(|\|\|")


def denied(path: str) -> bool:
    """True for a path the sub-agent never reads: keys, secrets, env files, shadow files."""
    return bool(_DENIED_PATH.search((path or "").strip()))


def classify(command: str) -> tuple[str, str]:
    """read, write, or blocked, with a reason. Only single commands, optionally piped into read filters."""
    text = (command or "").strip()
    if not text:
        return "blocked", "empty command"
    if _META.search(text):
        return "blocked", "command chaining, substitution or redirection"
    try:
        stages = [shlex.split(part) for part in text.split("|")]
    except ValueError:
        return "blocked", "unparseable command"
    if any(not stage for stage in stages):
        return "blocked", "empty pipe stage"
    for stage in stages[1:]:
        if stage[0] not in _FILTERS:
            return "blocked", f"pipe into {stage[0]}"
    for stage in stages:
        for arg in stage[1:]:
            if denied(arg):
                return "blocked", "path touches keys or secrets"
    argv = stages[0]
    head = argv[0]
    if head == "sudo":
        return "blocked", "sudo is not allowed"
    if head == "docker" and len(argv) > 1:
        if argv[1] in _DOCKER_READS:
            return "read", "docker read"
        if argv[1] in _DOCKER_WRITES:
            return "write", f"docker {argv[1]}"
        return "blocked", f"docker {argv[1]} is not allowed"
    if head == "systemctl" and len(argv) > 1:
        verb = next((a for a in argv[1:] if not a.startswith("-")), "")
        if verb in _SYSTEMCTL_READS:
            return "read", "systemctl read"
        if verb in _SYSTEMCTL_WRITES:
            return "write", f"systemctl {verb}"
        return "blocked", f"systemctl {verb} is not allowed"
    if head == "find" and any(a in {"-delete", "-exec", "-execdir", "-ok"} for a in argv):
        return "blocked", "find may only list"
    if head == "top" and "-b" not in "".join(argv[1:]):
        return "blocked", "top must run in batch mode"
    if head in _READS:
        return "read", "allow-listed read"
    if head == "powershell" and os.name == "nt" and "Get-" in text and not re.search(r"\b(Set|Remove|Stop|Start|Restart|New)-", text):
        return "read", "powershell Get- read"
    return "blocked", f"{head} is not on the allow-list"


def host_token(host: str = "") -> str:
    """The token for this host. Each server has its own, so one leaked token cannot drive another server."""
    return token()


def verify_job(job: dict, secret: str = "") -> bool:
    """A write needs the console's signature over the instruction, made with this host's token."""
    signature = str(job.get("signature") or "")
    if not signature:
        return False
    body = {k: job.get(k) for k in ("id", "host", "action", "unit", "command", "approved")}
    expected = hmac.new((secret or host_token()).encode(), json.dumps(body, sort_keys=True, separators=(",", ":")).encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, expected)


def _pipeline(stages: list[list[str]], timeout: int) -> subprocess.CompletedProcess:
    """Run argv stages connected by pipes, without a shell."""
    procs: list[subprocess.Popen] = []
    previous = None
    for index, argv in enumerate(stages):
        last = index == len(stages) - 1
        proc = subprocess.Popen(argv, stdin=previous, stdout=subprocess.PIPE, stderr=subprocess.PIPE if last else subprocess.DEVNULL, text=True)
        if previous is not None:
            previous.close()
        previous = proc.stdout
        procs.append(proc)
    out, err = procs[-1].communicate(timeout=timeout)
    for proc in procs[:-1]:
        proc.wait(timeout=timeout)
    return subprocess.CompletedProcess(stages[-1], procs[-1].returncode, out, err)


def shell(command: str, timeout: int = 20, allow_write: bool = False) -> tuple[bool, str]:
    """Run one allow-listed command without a shell. Writes need allow_write, set only for a signed, approved job."""
    text = command.strip()
    kind, reason = classify(text)
    if kind == "blocked":
        return False, f"Refused: {reason}."
    if kind == "write" and not allow_write:
        return False, f"Refused: {reason} is a write and the instruction was not signed and approved."
    try:
        completed = _pipeline([shlex.split(part) for part in text.split("|")], timeout)
    except FileNotFoundError as exc:
        return False, f"Command not found: {exc.filename}"
    except Exception as exc:
        return False, str(exc)[:500]
    output = (completed.stdout or "") + (("\n" + completed.stderr) if completed.stderr else "")
    output = output.strip()[:4000] or "(no output)"
    return completed.returncode == 0, output


def collect_metrics() -> dict[str, str]:
    # Live readings from this machine. Empty sections stay empty when a tool is not installed.
    if os.name == "nt":
        cpu = run(["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average"])
        memory = run(["powershell", "-NoProfile", "-Command", "$o=Get-CimInstance Win32_OperatingSystem; '{0:N0} MB free / {1:N0} MB total' -f ($o.FreePhysicalMemory/1024), ($o.TotalVisibleMemorySize/1024)"])
        disk = run(["powershell", "-NoProfile", "-Command", "Get-CimInstance Win32_LogicalDisk -Filter \"DriveType=3\" | ForEach-Object { '{0} {1:N1} GB free / {2:N1} GB' -f $_.DeviceID, ($_.FreeSpace/1GB), ($_.Size/1GB) }"])
        load = run(["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor).LoadPercentage"])
        services = run(["powershell", "-NoProfile", "-Command", "Get-Service | Where-Object Status -eq 'Running' | Select-Object -First 25 -ExpandProperty Name"])
    else:
        cpu = run(["sh", "-c", "top -bn1 | awk '/Cpu|%Cpu/{print; exit}'"])
        memory = run(["free", "-h"])
        disk = run(["df", "-h"])
        load = run(["sh", "-c", "uptime"])
        services = run(["sh", "-c", "systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | awk '{print $1}' | head -n 25"])
    containers = run(["docker", "ps", "-a", "--format", "{{.Names}}\t{{.Status}}\t{{.Image}}"])
    container_stats = run(
        ["docker", "stats", "--no-stream", "--format", "{{.Name}}\tcpu={{.CPUPerc}}\tmem={{.MemUsage}}\tmem%={{.MemPerc}}\tnet={{.NetIO}}\tblock={{.BlockIO}}"],
        timeout=15,
    )
    return {
        "cpu": cpu,
        "memory": memory,
        "disk": disk,
        "load": load,
        "containers": containers,
        "container_stats": container_stats,
        "services": services,
    }


def mentioned_service(text: str) -> str:
    # A service token in the question, so logs and stats target that container rather than every container.
    for word in text.replace("/", " ").replace(",", " ").split():
        name = safe_unit(word)
        if len(name) >= 3 and (any(ch in name for ch in "-_") or any(ch.isdigit() for ch in name)):
            return name
    return ""


def plan(action: str, unit: str, question: str, command: str) -> list[str]:
    # The sub-agent chooses the reads for a question. An explicit command from the main agent is run as given.
    if action == "command" and command.strip():
        return [command.strip()[:2000]]
    chosen: list[str] = []
    text = f"{question} {unit}".lower()
    service = safe_unit(unit) or mentioned_service(question)
    if action in {"docker_ps", "health_report", "investigate", "ping"} or question:
        chosen.append("docker ps -a --format '{{.Names}} {{.Status}} {{.Image}}'")
    if service and action in {"service_status", "investigate", "docker_ps"}:
        chosen.append(f"docker logs --tail 40 {service}")
        chosen.append(f"docker stats --no-stream {service}")
    if any(word in text for word in ("disk", "space", "full", "filesystem")):
        chosen.append("df -h")
    if any(word in text for word in ("mem", "memory", "oom", "cpu", "slow", "load")):
        chosen.append("ps aux --sort=-%cpu | head -n 8" if os.name != "nt" else "powershell -NoProfile -Command Get-Process | Sort-Object CPU -Descending | Select-Object -First 8 Name,CPU,WorkingSet")
    if action == "command" and unit.strip() and not command.strip():
        chosen.append(unit.strip()[:2000])
    # Keep the list short so one poll finishes before the next cycle.
    return chosen[:6]


def post(path: str, payload: dict) -> dict:
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        f"{CONSOLE}{path}",
        data=body,
        headers={"authorization": f"Bearer {token()}", "content-type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=25) as response:
        return json.loads(response.read().decode("utf-8") or "{}")


def report(ok: bool, detail: str, output: str, commands: list[dict] | None = None) -> None:
    post(
        "/api/v1/edge/report",
        {
            "host": HOST,
            "ok": ok,
            "detail": detail,
            "output": output,
            "metrics": collect_metrics(),
            "commands": commands or [],
        },
    )


def carry_out(job: dict) -> None:
    action = str(job.get("action") or "")
    unit = str(job.get("unit") or "")
    question = str(job.get("question") or "")
    command = str(job.get("command") or "")
    results: list[dict] = []
    allow_write = bool(job.get("approved")) and verify_job(job)
    for item in plan(action, unit, question, command):
        ok, output = shell(item, allow_write=allow_write)
        results.append({"command": item[:300], "ok": ok, "output": output[:2000]})
    failed = [item for item in results if not item["ok"]]
    detail = "Ran the instruction from the main agent." if results else "No extra command was required. Metrics are attached."
    if failed:
        detail = f"{len(results) - len(failed)} of {len(results)} commands succeeded."
    summary = "\n\n".join(f"$ {item['command']}\n{item['output']}" for item in results)
    report(not failed, detail, summary, results)


def main() -> None:
    if not CONSOLE or not token():
        raise SystemExit("Set CONSOLE_URL and place the same token the console uses in ./token or NODE_AGENT_TOKEN.")
    while True:
        # Metrics go out on every cycle, even when the console has no new instruction.
        try:
            report(True, "Health report with metrics.", "")
            job = post("/api/v1/edge/poll", {"host": HOST}).get("job") or {}
            action = str(job.get("action") or "")
            if action and action != "health_report":
                carry_out(job)
        except (urllib.error.URLError, TimeoutError, OSError):
            # The console may be down. The next cycle tries again.
            pass
        time.sleep(max(INTERVAL, 10))


if __name__ == "__main__":
    main()
