"""One sub-agent for any VM, including Amaara.

The console cannot open a connection to the machine. This process dials
the console, sends CPU, memory, disk, and container metrics, and runs the
instruction the main agent queued for this host. The same folder is what
you copy onto Amaara or any other server.
"""

from __future__ import annotations

import json
import os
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


def shell(command: str, timeout: int = 20) -> tuple[bool, str]:
    # The main agent already chose this command. It runs here because the console cannot reach the VM.
    text = command.strip()
    if not text:
        return False, "No command was provided."
    try:
        completed = subprocess.run(text, shell=True, capture_output=True, text=True, timeout=timeout, check=False)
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
    for item in plan(action, unit, question, command):
        ok, output = shell(item)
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
