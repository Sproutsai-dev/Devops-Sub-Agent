"""Sub-agent command allow-list. Run with: python -m pytest -q"""

import hashlib
import hmac
import json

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


def test_a_signed_restart_is_followed_by_a_self_check(monkeypatch):
    sent = {}
    monkeypatch.setattr(agent, "verify_job", lambda job, secret="": True)
    monkeypatch.setattr(agent, "shell", lambda item, allow_write=False: (True, "api"))
    monkeypatch.setattr(agent, "self_check", lambda unit, expect="running", digest="": {"ok": True, "detail": f"{unit} {expect}"})
    monkeypatch.setattr(agent.time, "sleep", lambda s: None)
    monkeypatch.setattr(agent, "report", lambda ok, detail, output, commands=None: sent.update(ok=ok, commands=commands))
    agent.carry_out({"action": "command", "command": "docker restart api", "approved": True})
    assert sent["commands"][-1]["command"] == "self-check api" and sent["ok"] is True


def test_log_reads_cover_the_time_asked_for():
    for question, since in (("why did api fail in the last 5 hours", 300), ("errors last hour", 60), ("errors last two days", 2880), ("last 24-hour logs", 1440), ("last couple of hours", 120), ("why did api fail", 30)):
        command = next(c for c in agent.plan("investigate", "api", question, "") if c.startswith("docker logs"))
        assert command == f"docker logs --since {since}m --tail 400 api"
        assert agent.classify(command)[0] == "read"
