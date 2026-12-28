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
    r"^/proc/[^/]+/environ|/etc/ssl/private|_history$|(^|/)\.(netrc|pgpass|my\.cnf|git-credentials)$|"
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
_META = re.compile(r"[;&`<>]|\$\(")
# A signed change is carried out once, and only soon after the console signed it.
JOB_MAX_AGE = 15 * 60
_LAST_JOB = ROOT / ".last-change"


def denied(path: str) -> bool:
    """True for a path the sub-agent never reads: keys, secrets, env files, shadow files."""
    text = (path or "").strip()
    return any(_DENIED_PATH.search(part) for part in (text, text.split("=", 1)[-1]))


def stages_of(text: str) -> list[list[str]]:
    """The commands of a pipe as word lists. A | inside quotes, as in grep -E 'error|fail', belongs to the pattern."""
    parts, start, quote, i = [], 0, "", 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and quote != "'":
            i += 1
        elif quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "|":
            parts.append(text[start:i])
            start = i + 1
        i += 1
    return [shlex.split(part) for part in [*parts, text[start:]]]


def _short(args: list[str], letters: str) -> bool:
    return any(re.match(rf"-[A-Za-z0-9]*[{letters}]", a) for a in args if not a.startswith("--"))


def _changes(argv: list[str]) -> str:
    """Why a command from the read list would write a file, run a program or change a setting, or ""."""
    head, args = argv[0], argv[1:]
    plain = [a for a in args if not a.startswith("-")]
    if head == "sort" and (_short(args, "o") or any(a.startswith(("--output", "--compress-program")) for a in args)):
        return "sort may not write a file"
    if head == "uniq" and len([a for a in plain if not a.isdigit()]) > 1:
        return "uniq may not write a file"
    if head == "awk" and (re.search(r"system\s*\(|getline|\||>|ENVIRON|@load|@include", " ".join(args)) or any(re.match(r"-[fieEl]|--(file|include|exec|load)", a) for a in args)):
        return "awk may not run a command"
    if head == "find" and any(re.fullmatch(r"-(delete|exec|execdir|ok|okdir|fprint\w*|fls)", a) for a in args):
        return "find may only list"
    if head == "date" and (any(a.startswith(("-s", "--set")) for a in args) or any(a.isdigit() for a in plain)):
        return "date may not set the clock"
    if head == "hostname" and (plain or any(a in {"-F", "--file", "-b", "--boot"} for a in args)):
        return "hostname may not set the name"
    if head == "dmesg" and (_short(args, "cCDEn") or any(a.startswith(("--clear", "--read-clear", "--console")) for a in args)):
        return "dmesg may not clear the log"
    if head == "journalctl" and any(a.startswith(("--vacuum", "--rotate", "--flush")) for a in args):
        return "journalctl may not delete logs"
    if head == "ss" and (_short(args, "K") or "--kill" in args):
        return "ss may not close connections"
    return ""


def classify(command: str) -> tuple[str, str]:
    """read, write, or blocked, with a reason. Only single commands, optionally piped into read filters."""
    text = (command or "").strip()
    if not text:
        return "blocked", "empty command"
    if _META.search(text):
        return "blocked", "command chaining, substitution or redirection"
    try:
        stages = stages_of(text)
    except ValueError:
        return "blocked", "unparseable command"
    if any(not stage for stage in stages):
        return "blocked", "empty pipe stage"
    for stage in stages[1:]:
        if stage[0] not in _FILTERS:
            return "blocked", f"pipe into {stage[0]}"
    for stage in stages:
        problem = _changes(stage)
        if problem:
            return "blocked", problem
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


def fresh(job: dict, now: float | None = None) -> str:
    """Why a signed change may not run now (too old, or already carried out), or "". The id holds the signing time."""
    match = re.fullmatch(r"edge-(\d{10,16})", str(job.get("id") or ""))
    if not match:
        return "the instruction has no signing time"
    signed = int(match.group(1))
    age = (time.time() if now is None else now) - signed / 1000
    if abs(age) > JOB_MAX_AGE:
        return f"the instruction was signed {abs(age) / 60:.0f} minutes {'ago' if age > 0 else 'in the future'}, or this server's clock is wrong"
    try:
        last = int(_LAST_JOB.read_text(encoding="utf-8").strip() or 0)
    except FileNotFoundError:
        last = 0
    except (OSError, ValueError):
        return "the record of the last change cannot be read"
    return "the instruction was already carried out" if signed <= last else ""


def remember(job: dict) -> bool:
    """Record the change before it runs, so the same instruction never runs twice, also after a restart."""
    try:
        _LAST_JOB.write_text(str(job.get("id") or "").removeprefix("edge-"), encoding="utf-8")
        return True
    except OSError:
        return False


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
    try:
        out, err = procs[-1].communicate(timeout=timeout)
        for proc in procs[:-1]:
            proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        # A command that ran out of time must not stay behind on the server.
        for proc in procs:
            proc.kill()
        for proc in procs:
            proc.wait()
        raise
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
        completed = _pipeline(stages_of(text), timeout)
    except FileNotFoundError as exc:
        return False, f"Command not found: {exc.filename}"
    except Exception as exc:
        return False, str(exc)[:500]
    output = (completed.stdout or "") + (("\n" + completed.stderr) if completed.stderr else "")
    output = output.strip()
    # Logs are cut at the start: the newest lines are the ones that matter.
    output = (output[-4000:] if re.match(r"docker logs|journalctl", text) else output[:4000]) or "(no output)"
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
    # The image digest each running container came from, so the main agent can verify a deploy on hosts it cannot SSH to.
    digests = run(
        ["sh", "-c", "docker ps --format '{{.Names}} {{.Image}}' | while read n i; do echo \"$n $(docker image inspect --format '{{join .RepoDigests \",\"}}' \"$i\" 2>/dev/null)\"; done"],
        timeout=15,
    ) if os.name != "nt" else ""
    return {
        "cpu": cpu,
        "memory": memory,
        "disk": disk,
        "load": load,
        "containers": containers,
        "container_stats": container_stats,
        "container_digests": digests,
        "services": services,
    }


_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def self_check(unit: str, expect: str = "running", digest: str = "") -> dict:
    """Read-only check of one container after a change: its state, its health check, and the image digest it runs.
    ok is False when the state is not what the change should have left, the health check is unhealthy, or the digest
    differs from the one given."""
    name = safe_unit(unit)
    if not name:
        return {"ok": False, "detail": "no container named", "state": "", "health": "", "digest": ""}
    out = run(["docker", "inspect", "--format", "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.Image}}", name])
    parts = out.split()
    if len(parts) < 3 or not parts[2].startswith("sha256:"):
        return {"ok": False, "detail": f"docker inspect {name}: {out[:200]}", "state": "", "health": "", "digest": ""}
    state, health, image_id = parts[0], parts[1], parts[2]
    repo_digests = run(["docker", "image", "inspect", "--format", "{{join .RepoDigests \" \"}}", image_id])
    running_digest = (_DIGEST.findall(repo_digests) or [""])[0]
    problems = []
    if expect == "running" and state != "running":
        problems.append(f"state is {state}, expected running")
    if expect == "stopped" and state == "running":
        problems.append("still running, expected stopped")
    if health == "unhealthy":
        problems.append("health check is unhealthy")
    if digest and digest not in _DIGEST.findall(repo_digests):
        problems.append(f"runs {running_digest[:19] or 'an unknown image'}, expected {digest[:19]}")
    detail = "; ".join(problems) or f"{name} is {state}, health {health}, image {running_digest[:19] or image_id[:19]}"
    return {"ok": not problems, "detail": detail, "state": state, "health": health, "digest": running_digest}


def _changed_unit(command: str) -> tuple[str, str]:
    """(unit, expected state) for a docker start/stop/restart command, else ("", "")."""
    argv = command.split()
    if len(argv) >= 3 and argv[0] == "docker" and argv[1] in _DOCKER_WRITES:
        return argv[2], "stopped" if argv[1] == "stop" else "running"
    return "", ""


def mentioned_service(text: str) -> str:
    # A service token in the question, so logs and stats target that container rather than every container.
    for word in text.replace("/", " ").replace(",", " ").split():
        name = safe_unit(word)
        if len(name) >= 3 and (any(ch in name for ch in "-_") or any(ch.isdigit() for ch in name)):
            return name
    return ""


COUNT_WORDS = {"a": 1, "an": 1, "one": 1, "two": 2, "couple": 2, "couple of": 2, "three": 3, "few": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "twelve": 12, "fifteen": 15, "twenty": 20, "thirty": 30}


def log_minutes(question: str) -> int:
    """The period the question names for logs ("last 5 hours", "2 hours logs", "last two days"), else 30 minutes."""
    size = {"m": 1, "h": 60, "d": 1440, "w": 10080}
    unit = r"(months?|mins?|minutes?|hrs?|hours?|days?|weeks?|m|h|d)\b"
    numbers = r"(\d{1,4}(?:\.\d{1,2})?|" + "|".join(sorted((word for word in COUNT_WORDS if word not in {"a", "an"}), key=len, reverse=True)) + r")[\s-]*"
    text = question or ""
    match = re.search(r"\b(?:last|past|previous)\s+(?:an?\s+)?" + numbers + unit, text, re.IGNORECASE)
    match = match or re.search(r"(?<!every )(?<!each )(?<!after )(?<![\w.-])" + numbers + unit, text, re.IGNORECASE)
    if match:
        words, named = match.group(1).lower(), match.group(2).lower()
        count = COUNT_WORDS[words] if words in COUNT_WORDS else float(words)
        return 43200 if named.startswith("mo") else max(1, min(43200, round(count * size[named[0]])))
    match = re.search(r"\b(?:last|past|previous)\s+(hour|day|week|month)\b", text, re.IGNORECASE)
    return {"hour": 60, "day": 1440, "week": 10080, "month": 43200}[match.group(1).lower()] if match else 30


def plan(action: str, unit: str, question: str, command: str) -> list[str]:
    # The sub-agent chooses the reads for a question. An explicit command from the main agent is run as given.
    if action == "self_check":
        return []
    if action == "command" and command.strip():
        return [command.strip()[:2000]]
    chosen: list[str] = []
    text = f"{question} {unit}".lower()
    service = safe_unit(unit) or mentioned_service(question)
    if action in {"docker_ps", "health_report", "investigate", "ping"} or question:
        chosen.append("docker ps -a --format '{{.Names}} {{.Status}} {{.Image}}'")
    if service and action in {"service_status", "investigate", "docker_ps"}:
        chosen.append(f"docker logs --since {log_minutes(question)}m --tail 400 {service}")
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
    if allow_write:
        why = fresh(job) or ("" if remember(job) else "the change could not be recorded, so it could run twice")
        if why:
            report(False, f"Not run: {why}.", "", [{"command": command[:300], "ok": False, "output": f"Refused: {why}."}])
            return
    for item in plan(action, unit, question, command):
        ok, output = shell(item, allow_write=allow_write)
        results.append({"command": item[:300], "ok": ok, "output": output[:2000]})
        changed, expect = _changed_unit(item) if ok and classify(item)[0] == "write" else ("", "")
        if changed:
            # Every change is verified right away with reads: state, health check and image digest.
            time.sleep(3)
            check = self_check(changed, expect)
            results.append({"command": f"self-check {changed}", "ok": check["ok"], "output": check["detail"]})
    if action == "self_check":
        check = self_check(unit, str(job.get("expect") or "running"), str(job.get("digest") or ""))
        results.append({"command": f"self-check {safe_unit(unit)}", "ok": check["ok"], "output": check["detail"]})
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
