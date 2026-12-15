# Devops-Sub-Agent

One program for every VM. Copy this folder onto Amaara, a Windows node, or any other server. The machine calls the console. The console does not open a connection to the machine.

## What it does

Every 10 seconds it sends a metrics report from the VM: load, CPU, memory, disk, running services, `docker ps`, and per-container CPU, memory, network, and block usage.

It then asks the console for one instruction meant for this host. The main agent can ask it to investigate a question or to run a command. The sub-agent chooses the diagnostic commands for a question, runs an explicit command when the main agent sent one, and sends the command output back with a fresh metrics snapshot.

Chat answers include that report. The console cannot collect CPU, memory, or container readings from a VM it cannot reach.

## Install

1. Install Python 3.11 or newer on the VM.
2. Copy this folder to `/opt/Devops-Sub-Agent`.
3. Copy the console token file to `/opt/Devops-Sub-Agent/token`. On the console machine that file is `Devops-Sub-Agent/token`, or the value of `NODE_AGENT_TOKEN`. Do not commit it. Restrict it with `chmod 600`.
4. Set `CONSOLE_URL` to an address this VM can reach. `http://127.0.0.1:3847` is only the console itself. Use the console machine's Tailscale name and port 3847, for example `http://<console-tailscale-name>:3847`.
5. Set `OPS_HOST` when the name in the Fleet list is not the OS hostname. Leave it unset when they already match.
6. Start it:

```
cd /opt/Devops-Sub-Agent
CONSOLE_URL=http://<console-tailscale-name>:3847 python3 agent.py
```

7. Keep it running with systemd:

```
[Unit]
Description=Ops sub-agent
After=network-online.target

[Service]
WorkingDirectory=/opt/Devops-Sub-Agent
Environment=CONSOLE_URL=http://<console-tailscale-name>:3847
Environment=OPS_HOST=<name shown in Fleet>
ExecStart=/usr/bin/python3 /opt/Devops-Sub-Agent/agent.py
Restart=always

[Install]
WantedBy=multi-user.target
```

On Windows, run the same `agent.py` with `CONSOLE_URL` and `OPS_HOST` set. Python is the only dependency.

## How it connects

The agent sends `POST /api/v1/edge/report` with the health report, then `POST /api/v1/edge/poll` with its host name. Both calls use `Authorization: Bearer` and the shared token. The console checks that token and does not use the browser login.

Each host has its own waiting instruction. A poll from one VM does not take a job queued for another.

When an operator runs a read, the console holds that instruction until the next poll from that host. The agent runs it and posts the result on the following report. A machine that is online on Tailscale still counts as reachable before the first report arrives.
