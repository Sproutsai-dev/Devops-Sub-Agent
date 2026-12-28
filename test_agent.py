"""Sub-agent command allow-list. Run with: python -m pytest -q"""

import hashlib
import hmac
import json
import time

import pytest

import agent


def test_denied_paths():
    assert agent.denied("/home/foo/.ssh/id_rsa")
    assert agent.denied("/etc/shadow")
    assert agent.denied("app.pem")
    assert agent.denied("service-key.json")
    assert agent.denied(".env")
    assert not agent.denied("/var/log/syslog")
    assert not agent.denied("/tmp/app.log")


def test_classify():
    assert agent.classify("docker ps -a")[0] == "read"
    assert agent.classify("docker logs --tail 40 api | grep -i error")[0] == "read"
    assert agent.classify("ps aux --sort=-%cpu | head -n 8")[0] == "read"
    assert agent.classify("docker restart api")[0] == "write"
    assert agent.classify("docker rm api")[0] == "blocked"
    assert agent.classify("cat /etc/shadow")[0] == "blocked"
    assert agent.classify("ls; rm -rf /")[0] == "blocked"
    assert agent.classify("echo $(id)")[0] == "blocked"
    assert agent.classify("ls | sh")[0] == "blocked"
    assert agent.classify("sudo docker ps")[0] == "blocked"
    assert agent.classify("find / -name x -delete")[0] == "blocked"
    assert agent.classify("curl http://x")[0] == "blocked"


def test_write_needs_signed_approved_job(monkeypatch):
    monkeypatch.setenv("NODE_AGENT_TOKEN", "host-secret")
    ok, out = agent.shell("docker restart api")
    assert not ok and "not signed" in out
    job = {"id": "j1", "host": "h", "action": "command", "unit": "", "command": "docker restart api", "approved": True}
    body = json.dumps({k: job.get(k) for k in ("id", "host", "action", "unit", "command", "approved")}, sort_keys=True, separators=(",", ":"))
    job["signature"] = hmac.new(b"host-secret", body.encode(), hashlib.sha256).hexdigest()
    assert agent.verify_job(job)
    job["command"] = "docker stop api"
    assert not agent.verify_job(job)


def test_reads_run_without_shell():
    ok, out = agent.shell("uname")
    assert ok and out


def test_self_check_reads_state_health_and_digest(monkeypatch):
    digest = "sha256:" + "c" * 64
    image = "sha256:" + "d" * 64

    def fake_run(argv, timeout=12):
        if argv[:2] == ["docker", "inspect"]:
            return f"running healthy {image}"
        if argv[:3] == ["docker", "image", "inspect"]:
            return f"registry/api@{digest}"
        return ""

    monkeypatch.setattr(agent, "run", fake_run)
    assert agent.self_check("api")["ok"] is True
    assert agent.self_check("api", digest=digest)["digest"] == digest
    assert agent.self_check("api", digest="sha256:" + "e" * 64)["ok"] is False
    assert agent.self_check("api", expect="stopped")["ok"] is False


def test_self_check_flags_an_exited_container(monkeypatch):
    monkeypatch.setattr(agent, "run", lambda argv, timeout=12: "exited none sha256:" + "d" * 64 if argv[1] == "inspect" else "")
    result = agent.self_check("api")
    assert result["ok"] is False and "expected running" in result["detail"]


def test_a_signed_restart_is_followed_by_a_self_check(monkeypatch, tmp_path):
    sent = {}
    monkeypatch.setattr(agent, "verify_job", lambda job, secret="": True)
    monkeypatch.setattr(agent, "shell", lambda item, allow_write=False: (True, "api"))
    monkeypatch.setattr(agent, "self_check", lambda unit, expect="running", digest="": {"ok": True, "detail": f"{unit} {expect}"})
    monkeypatch.setattr(agent.time, "sleep", lambda s: None)
    monkeypatch.setattr(agent, "report", lambda ok, detail, output, commands=None: sent.update(ok=ok, commands=commands))
    monkeypatch.setattr(agent, "_LAST_JOB", tmp_path / "last")
    agent.carry_out({"id": f"edge-{int(time.time() * 1000)}", "action": "command", "command": "docker restart api", "approved": True})
    assert sent["commands"][-1]["command"] == "self-check api" and sent["ok"] is True


def test_log_reads_cover_the_time_asked_for():
    for question, since in (("why did api fail in the last 5 hours", 300), ("errors last hour", 60), ("errors last two days", 2880), ("last 24-hour logs", 1440), ("last couple of hours", 120), ("why did api fail", 30)):
        command = next(c for c in agent.plan("investigate", "api", question, "") if c.startswith("docker logs"))
        assert command == f"docker logs --since {since}m --tail 400 api"
        assert agent.classify(command)[0] == "read"


@pytest.mark.parametrize("command", [
    "ps aux | awk 'BEGIN{system(\"id\")}'", "ps aux | awk '{print | \"sh\"}'", "ps aux | sort -o /tmp/x", "find / -fprint /tmp/x", "find / -okdir ls",
    "date -s 2020-01-01", "hostname newname", "dmesg -C", "journalctl --vacuum-size=1M", "ss -K dst 10.0.0.1", "cat /proc/1/environ",
    "df -h | grep x --file=/etc/shadow", "cat /root/.bash_history",
])
def test_a_read_that_changes_something_is_blocked(command):
    assert agent.classify(command)[0] == "blocked"


def test_a_pattern_with_a_bar_is_one_command():
    assert agent.classify("docker logs --tail 200 api | grep -E 'error|fail'")[0] == "read"
    assert agent.shell("uname | grep -E 'Linux|Darwin'")[0] is True
    assert agent.classify("docker ps | grep 'a' | sh")[0] == "blocked"


def test_a_signed_change_runs_once_and_only_while_it_is_new(monkeypatch, tmp_path):
    ran, told = [], []
    monkeypatch.setattr(agent, "_LAST_JOB", tmp_path / "last")
    monkeypatch.setattr(agent, "verify_job", lambda job, secret="": True)
    monkeypatch.setattr(agent, "shell", lambda item, allow_write=False: (ran.append(item), (True, "api"))[1])
    monkeypatch.setattr(agent, "self_check", lambda unit, expect="running", digest="": {"ok": True, "detail": ""})
    monkeypatch.setattr(agent.time, "sleep", lambda s: None)
    monkeypatch.setattr(agent, "report", lambda ok, detail, output, commands=None: told.append((ok, detail)))
    now = int(time.time() * 1000)
    job = {"id": f"edge-{now}", "action": "command", "command": "docker restart api", "approved": True}
    agent.carry_out(job)
    agent.carry_out(job)
    assert len(ran) == 1 and told[-1] == (False, "Not run: the instruction was already carried out.")
    agent.carry_out({**job, "id": f"edge-{now - 3600_000}"})
    assert len(ran) == 1 and "60 minutes ago" in told[-1][1]
    agent.carry_out({**job, "id": f"edge-{now + 1}"})
    assert len(ran) == 2


def test_a_command_that_runs_out_of_time_is_stopped():
    started = time.time()
    ok, _ = agent.shell("tail -f /dev/null | grep x", timeout=1)
    assert not ok and time.time() - started < 4
