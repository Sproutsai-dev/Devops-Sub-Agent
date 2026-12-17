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
