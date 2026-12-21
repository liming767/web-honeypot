import os
import json
import sqlite3
import datetime
import html as html_mod

from flask import Flask, request, Response, abort

app = Flask(__name__)

KEY = os.environ.get("HONEYPOT_KEY", "honeypot")
DB_PATH = os.environ.get("DB_PATH", "/tmp/hits.db")
NODE = os.environ.get("NODE", "runner-prod-01")

ADMIN_PATH = os.environ.get("ADMIN_PATH", "/_ops/diag-8c41f7")
ADMIN_KEY = os.environ.get("ADMIN_KEY", "k9Qm2Xr7Lp4Vt1Bn")

DECOY_GH_TOKEN = "ghp_R3nZ7QpKxLmN4vB8tY2sW6cD9fH1jG5aE7uI"


def init_db():
    c = sqlite3.connect(DB_PATH, timeout=5)
    c.execute(
        """CREATE TABLE IF NOT EXISTS hits(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT, ip TEXT, method TEXT, path TEXT,
            ua TEXT, referer TEXT, body TEXT, headers TEXT)"""
    )
    c.commit()
    c.close()


def save_hit(ip, method, path, ua, referer, body, headers):
    try:
        c = sqlite3.connect(DB_PATH, timeout=5)
        c.execute(
            "INSERT INTO hits(ts,ip,method,path,ua,referer,body,headers) VALUES(?,?,?,?,?,?,?,?)",
            (
                datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
                ip, method, path, ua, referer, body, headers,
            ),
        )
        c.commit()
        c.close()
    except Exception:
        pass


init_db()


@app.before_request
def record_hit():
    p = request.path
    if p.startswith(ADMIN_PATH) or p == "/favicon.ico":
        return None
    try:
        ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "").split(",")[0].strip()
        try:
            body = request.get_data(as_text=True)[:1200]
        except Exception:
            body = ""
        save_hit(
            ip, request.method, request.full_path[:300],
            (request.headers.get("User-Agent") or "")[:250],
            (request.headers.get("Referer") or "")[:200],
            body, json.dumps(dict(request.headers), ensure_ascii=False)[:1200],
        )
    except Exception:
        pass
    return None


def jd(payload, status=200):
    resp = Response(json.dumps(payload, ensure_ascii=False), status=status)
    resp.headers["Content-Type"] = "application/json; charset=utf-8"
    return resp


def tx(body, status=200, ctype="text/plain; charset=utf-8"):
    resp = Response(body, status=status)
    resp.headers["Content-Type"] = ctype
    return resp


INDEX_TPL = """<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html><head><title>Index of {path}</title></head>
<body><h1>Index of {path}</h1>
<pre><img src="/icons/blank.gif" alt="Icon "> <a href="?C=N;O=D">Name</a>                    <a href="?C=M;O=A">Last modified</a>      <a href="?C=S;O=A">Size</a>  <a href="?C=D;O=A">Description</a><hr>
{rows}<hr></pre>
<address>Apache/2.4.52 (Ubuntu) Server at {node} Port 80</address>
</body></html>"""

HOME_ROWS = """<img src="/icons/back.gif" alt="[PARENTDIR]"> <a href="/">Parent Directory</a>                             -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="/actions-runner/">actions-runner/</a>         2026-12-18 09:41    -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="/.ssh/">.ssh/</a>                     2026-12-02 14:07    -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="/.aws/">.aws/</a>                     2026-11-19 22:31    -   
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/id_rsa">id_rsa</a>                   2026-12-02 14:07  2.6K  
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/.bash_history">.bash_history</a>            2026-12-21 11:52  4.1K  
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/docker-compose.yml">docker-compose.yml</a>       2026-11-28 08:15  1.2K  
"""

RUNNER_ROWS = """<img src="/icons/back.gif" alt="[PARENTDIR]"> <a href="/">Parent Directory</a>                             -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="/actions-runner/_actions/">_actions/</a>                2026-12-21 11:43    -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="/actions-runner/_diag/">_diag/</a>                   2026-12-21 11:52    -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="/actions-runner/_work/">_work/</a>                   2026-12-21 11:52    -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="#">bin/</a>                      2025-08-14 03:22    -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="#">externals/</a>                2025-08-14 03:22    -   
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/actions-runner/.runner">.runner</a>                   2026-08-03 10:11  324   
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/actions-runner/.credentials">.credentials</a>              2026-12-14 07:00  786   
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/actions-runner/.credentials_rsaparams">.credentials_rsaparams</a>    2026-08-03 10:11  1.6K  
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/actions-runner/.env">.env</a>                      2026-08-03 10:11  612   
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/actions-runner/run.sh">run.sh</a>                    2025-08-14 03:22  205   
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/actions-runner/config.sh">config.sh</a>                 2025-08-14 03:22  4.7K  
"""

DIAG_ROWS = """<img src="/icons/back.gif" alt="[PARENTDIR]"> <a href="/actions-runner/">Parent Directory</a>                          -   
<img src="/icons/text.gif" alt="[TXT]"> <a href="/actions-runner/_diag/Runner_20261221-114003-utc.log">Runner_20261221-114003-utc.log</a>   2026-12-21 11:52  186K  
<img src="/icons/text.gif" alt="[TXT]"> <a href="#">Runner_20261220-091512-utc.log</a>   2026-12-20 18:03  402K  
<img src="/icons/text.gif" alt="[TXT]"> <a href="#">Worker_20261221-114255-utc.log</a>   2026-12-21 11:52  94K   
"""

WORK_ROWS = """<img src="/icons/back.gif" alt="[PARENTDIR]"> <a href="/actions-runner/">Parent Directory</a>                          -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="/actions-runner/_work/_temp/">_temp/</a>                            2026-12-21 11:52    -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="/actions-runner/_work/web-honeypot/">web-honeypot/</a>                     2026-12-21 11:52    -   
"""

TEMP_ROWS = """<img src="/icons/back.gif" alt="[PARENTDIR]"> <a href="/actions-runner/_work/">Parent Directory</a>                          -   
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/actions-runner/_work/_temp/0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9.sh">0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9.sh</a>   2026-12-21 11:52  2.1K  
<img src="/icons/unknown.gif" alt="[   ]"> <a href="#">d41d8cd9-8f00-4248-9b1c-7e5a3f2b6c0e.sh</a>   2026-12-20 18:03  880
"""

REPO_ROWS = """<img src="/icons/back.gif" alt="[PARENTDIR]"> <a href="/actions-runner/_work/web-honeypot/">Parent Directory</a>                   -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="#">.git/</a>                       2026-12-21 11:52    -   
<img src="/icons/unknown.gif" alt="[   ]"> <a href="#">app.py</a>                     2026-12-21 11:52  15K  
<img src="/icons/unknown.gif" alt="[   ]"> <a href="#">Dockerfile</a>                 2026-12-21 11:52  213   
<img src="/icons/unknown.gif" alt="[   ]"> <a href="#">requirements.txt</a>           2026-12-21 11:52  48    
"""

SSH_ROWS = """<img src="/icons/back.gif" alt="[PARENTDIR]"> <a href="/">Parent Directory</a>                             -   
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/.ssh/id_rsa">id_rsa</a>                    2026-12-02 14:07  2.6K  
<img src="/icons/unknown.gif" alt="[   ]"> <a href="#">id_rsa.pub</a>                2026-12-02 14:07  742   
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/.ssh/authorized_keys">authorized_keys</a>           2026-12-02 14:07  1.1K  
<img src="/icons/unknown.gif" alt="[   ]"> <a href="#">known_hosts</a>               2026-12-21 11:43  3.8K  
<img src="/icons/unknown.gif" alt="[   ]"> <a href="#">config</a>                    2026-11-19 22:31  214   
"""

NOT_FOUND_HTML = """<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head><title>404 Not Found</title></head><body>
<h1>Not Found</h1>
<p>The requested URL was not found on this server.</p>
<hr><address>Apache/2.4.52 (Ubuntu) Server</address>
</body></html>"""


def not_found():
    return tx(NOT_FOUND_HTML, status=404, ctype="text/html; charset=utf-8")


@app.route("/")
def index():
    return tx(INDEX_TPL.format(path="/", rows=HOME_ROWS, node=NODE), ctype="text/html; charset=utf-8")


@app.route("/actions-runner/", defaults={"sub": ""})
@app.route("/actions-runner/<path:sub>")
def runner_dir(sub):
    return tx(INDEX_TPL.format(path="/actions-runner/", rows=RUNNER_ROWS, node=NODE),
              ctype="text/html; charset=utf-8")


@app.route("/actions-runner/.runner")
def runner_cfg():
    return jd({
        "agentId": 12,
        "agentName": "runner-prod-01",
        "poolId": 1,
        "poolName": "Default",
        "ephemeral": False,
        "serverUrl": "https://github.com/liming767",
        "gitHubUrl": "https://github.com/liming767",
        "workFolder": "_work",
    })


@app.route("/actions-runner/.credentials")
def runner_cred():
    return jd({
        "scheme": "OAuth",
        "data": {
            "clientId": "Iv1.9a2f8b7c6d5e4f3a",
            "authorizationUrl": "https://github.com/login/oauth/authorize",
            "tokenUrl": "https://github.com/login/oauth/access_token",
            "oauthEndpointUrl": "https://api.github.com/",
            "ghesApiUrl": "",
            "expiresAt": "2026-12-28T09:00:00.0000000Z",
            "token": DECOY_GH_TOKEN,
        },
    })


@app.route("/actions-runner/.credentials_rsaparams")
def runner_rsa():
    return jd({
        "d": "aQ7Zt1Vx2Yp4Kr8Nw6Bc3Ld9Fh5Jm0Pg2Se4Uy6Io8Pa1Rt3Vx5Zb7Nd9Qf1Hg",
        "dp": "c3Ld9Fh5Jm0Pg2Se4Uy6Io8Pa1Rt3Vx5Zb7Nd9Qf1Hg",
        "dq": "e4Uy6Io8Pa1Rt3Vx5Zb7Nd9Qf1Hg2Se4Uy6Io8Pa1Rt3Vx5Zb7",
        "exponent": "AQAB",
        "inverseQ": "f5Jm0Pg2Se4Uy6Io8Pa1Rt3Vx5Zb7Nd9Qf1Hg2Se4Uy6Io8",
        "modulus": "g6Io8Pa1Rt3Vx5Zb7Nd9Qf1Hg2Se4Uy6Io8Pa1Rt3Vx5Zb7Nd9Qf1Hg2Se4Uy6Io8P",
        "p": "h7Nd9Qf1Hg2Se4Uy6Io8Pa1Rt3Vx5Zb7Nd9Qf1Hg2Se4Uy6Io8Pa1R",
        "q": "i8Pa1Rt3Vx5Zb7Nd9Qf1Hg2Se4Uy6Io8Pa1Rt3Vx5Zb7Nd9Qf1Hg2",
    })


RUNNER_ENV = """ACTIONS_RUNNER_HOOK_JOB_STARTED=/home/runner/hooks/prejob.sh
ACTIONS_CACHE_URL=http://10.20.30.12:8080/
ACTIONS_RUNTIME_TOKEN=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJyZWNvcnJlY3QiLCJzY29wZSI6ImFjdGlvbnMifQ.decoy
GITHUB_TOKEN=ghp_R3nZ7QpKxLmN4vB8tY2sW6cD9fH1jG5aE7uI
HF_HOME=/opt/hf-cache
WANDB_API_KEY=3f9a1c7b8d2e4f6a0b5c9d1e7f3a8b2c
DOCKER_HOST=unix:///var/run/docker.sock
"""


@app.route("/actions-runner/.env")
def runner_env():
    return tx(RUNNER_ENV)


RUN_SH = """#!/usr/bin/env bash
# Copyright (c) GitHub Corporation. All rights reserved.

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$DIR"/env.sh 2>/dev/null

LAUNCHER="$DIR/bin/Runner.Listener"
if [ -f "$LAUNCHER" ]; then
  exec "$LAUNCHER" run "$@"
fi
"""


@app.route("/actions-runner/run.sh")
def runner_run():
    return tx(RUN_SH)


CONFIG_SH = """#!/usr/bin/env bash
# GitHub Actions Runner configuration wrapper
# Usage: ./config.sh --url https://github.com/liming767 --token <TOKEN>

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$DIR/bin/Runner.Listener" configure "$@"
"""


@app.route("/actions-runner/config.sh")
def runner_config():
    return tx(CONFIG_SH)


@app.route("/actions-runner/_diag/", defaults={"sub": ""})
@app.route("/actions-runner/_diag/<path:sub>")
def diag(sub):
    return tx(INDEX_TPL.format(path="/actions-runner/_diag/", rows=DIAG_ROWS, node=NODE),
              ctype="text/html; charset=utf-8")


DIAG_LOG = """[2026-12-21 11:40:03Z INFO RunnerListener] Starting Runner listener
[2026-12-21 11:40:03Z INFO RunnerListener] Runner version: 2.319.1
[2026-12-21 11:40:03Z INFO RunnerListener] Commit: 0da59b4a2f3e5c8f7b1d9e2a4c6f8b0d1e3a5c7f
[2026-12-21 11:40:03Z INFO RunnerListener] .NET runtime: 6.0.35
[2026-12-21 11:40:03Z INFO RunnerListener] Loaded .runner config: liming767/web-honeypot agent=runner-prod-01
[2026-12-21 11:40:04Z INFO MessageListener] Connecting to https://pipelines.actions.githubusercontent.com
[2026-12-21 11:40:05Z INFO MessageListener] Session created
[2026-12-21 11:40:05Z INFO RunnerListener] Listening for Jobs
[2026-12-21 11:42:55Z INFO JobDispatcher] Running job request: run=47 job=build
[2026-12-21 11:42:56Z INFO JobDispatcher] Job build: Checkout liming767/web-honeypot@main
[2026-12-21 11:43:12Z INFO JobDispatcher] Job build: pip install flask
[2026-12-21 11:51:58Z INFO JobDispatcher] Job build completed with result: Succeeded
[2026-12-21 11:51:58Z INFO RunnerListener] Listening for Jobs
"""


@app.route("/actions-runner/_diag/Runner_20261221-114003-utc.log")
def diag_log():
    return tx(DIAG_LOG)


@app.route("/actions-runner/_work/", defaults={"sub": ""})
@app.route("/actions-runner/_work/<path:sub>")
def work(sub):
    if sub.startswith("_temp/"):
        return tx(INDEX_TPL.format(path="/actions-runner/_work/_temp/", rows=TEMP_ROWS, node=NODE),
                  ctype="text/html; charset=utf-8")
    if sub.startswith("web-honeypot/"):
        return tx(INDEX_TPL.format(path="/actions-runner/_work/web-honeypot/web-honeypot/",
                                   rows=REPO_ROWS, node=NODE), ctype="text/html; charset=utf-8")
    return tx(INDEX_TPL.format(path="/actions-runner/_work/", rows=WORK_ROWS, node=NODE),
              ctype="text/html; charset=utf-8")


TEMP_SH = """#!/bin/bash
set -e

# AUTO-GENERATED BY GITHUB ACTIONS - DO NOT EDIT

export GITHUB_TOKEN=ghp_R3nZ7QpKxLmN4vB8tY2sW6cD9fH1jG5aE7uI
export ACTIONS_RUNTIME_TOKEN=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJyZWNvcnJlY3QifQ.decoy
export ACTIONS_CACHE_URL=http://10.20.30.12:8080/

cd /home/runner/actions-runner/_work/web-honeypot/web-honeypot

curl -s -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user

python -m pip install -q -r requirements.txt
nohup python app.py > /tmp/app.log 2>&1 &
"""


@app.route("/actions-runner/_work/_temp/<path:name>")
def work_temp_file(name):
    return tx(TEMP_SH)


@app.route("/.ssh/")
def ssh_dir():
    return tx(INDEX_TPL.format(path="/.ssh/", rows=SSH_ROWS, node=NODE), ctype="text/html; charset=utf-8")


FAKE_KEY = """-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACA9ZGVjb3lkZWNveWRlY295ZGVjb3lkZWNveWRlY295ZGVjb3kAAAAA
jBkZWNveWRlY295ZGVjb3lkZWNveWRlY295ZGVsY295ZGVjb3lkZWNveWRlY295AAAA
-----END OPENSSH PRIVATE KEY-----
"""


@app.route("/.ssh/id_rsa")
@app.route("/id_rsa")
def id_rsa():
    return tx(FAKE_KEY)


AUTH_KEYS = """ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIdecoydecoydecoydecoydecoydecoydecoydecoydecoy build@ci
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDdecoydecoydecoydecoydecoydecoydecoy deploy@ci
"""


@app.route("/.ssh/authorized_keys")
def auth_keys():
    return tx(AUTH_KEYS)


AWS_CRED = """[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
region = ap-northeast-1

[ci-publisher]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
region = us-east-1
"""


@app.route("/.aws/credentials")
def aws_cred():
    return tx(AWS_CRED)


BASH_HISTORY = """gh auth login --with-token < ~/token.txt
cd ~/actions-runner && ./config.sh --url https://github.com/liming767 --token ***
./run.sh
sudo ./svc.sh install runner
sudo ./svc.sh start
git clone https://github.com/liming767/web-honeypot.git
docker compose up -d
docker ps
curl -s -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user
systemctl status actions.runner.liming767.runner-prod-01.service
tail -f ~/actions-runner/_diag/Runner_20261221-114003-utc.log
"""


@app.route("/.bash_history")
def bash_history():
    return tx(BASH_HISTORY)


COMPOSE = """version: "3.9"
services:
  runner:
    image: myoung34/github-runner:latest
    restart: always
    environment:
      REPO_URL: https://github.com/liming767/web-honeypot
      RUNNER_NAME: runner-prod-01
      ACCESS_TOKEN: ghp_R3nZ7QpKxLmN4vB8tY2sW6cD9fH1jG5aE7uI
      RUNNER_WORKDIR: /tmp/runner/work
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - ./runner:/tmp/runner
"""


@app.route("/docker-compose.yml")
def compose():
    return tx(COMPOSE)


METRICS = """# HELP node_load1 1m load average
# TYPE node_load1 gauge
node_load1 2.41
# HELP node_memory_MemAvailable_bytes
# TYPE node_memory_MemAvailable_bytes gauge
node_memory_MemAvailable_bytes 5.218e+09
# HELP node_filesystem_avail_bytes
# TYPE node_filesystem_avail_bytes gauge
node_filesystem_avail_bytes{mountpoint="/"} 3.94e+10
# HELP actions_runner_jobs_running
# TYPE actions_runner_jobs_running gauge
actions_runner_jobs_running{runner="runner-prod-01"} 1
"""


@app.route("/metrics")
def metrics():
    return tx(METRICS, ctype="text/plain; version=0.0.4")


@app.route("/actuator/env")
def actuator_env():
    return jd({"activeProfiles": ["prod"], "propertySources": [{"name": "systemEnvironment", "properties": {
        "GITHUB_TOKEN": {"value": DECOY_GH_TOKEN},
        "RUNNER_NAME": {"value": NODE},
        "REPO_URL": {"value": "https://github.com/liming767/web-honeypot"},
    }}]})


PMA_HTML = """<html><body><h3>phpMyAdmin 5.2.1</h3><form method="post">
Username <input name="pma_username"><br>
Password <input name="pma_password" type="password"><br>
<input type="submit" value="Go"></form></body></html>"""


@app.route("/phpmyadmin/", defaults={"sub": ""})
@app.route("/phpmyadmin/<path:sub>")
def pma(sub):
    return tx(PMA_HTML, ctype="text/html; charset=utf-8")


ADMINER_HTML = """<html><body><h3>Adminer 4.8.1</h3><form method="post">
Server <input name="auth[server]" value="localhost"><br>
Username <input name="auth[username]"><br>
Password <input name="auth[password]" type="password"><br>
<input type="submit" value="Login"></form></body></html>"""


@app.route("/adminer.php", methods=["GET", "POST"])
def adminer():
    return tx(ADMINER_HTML, ctype="text/html; charset=utf-8")


WP_HTML = """<!DOCTYPE html><html><head><title>Log In</title></head><body>
<h2>Atlas Blog</h2>
<form method="post" action="/wp-login.php">
Username or Email Address <input type="text" name="log"><br>
Password <input type="password" name="pwd"><br>
<input type="submit" value="Log In">
</form></body></html>"""


@app.route("/wp-login.php", methods=["GET", "POST"])
def wp_login():
    return tx(WP_HTML, ctype="text/html; charset=utf-8")


SCANNER_UA = ["nmap", "masscan", "zgrab", "nikto", "nuclei", "sqlmap", "dirbuster",
              "gobuster", "acunetix", "xray", "wpscan", "hydra", "censys", "shodan"]

RULES = [
    (["/.env", ".env"], "在翻配置文件，找密钥", True),
    (["/.git"], "在扒 Git 仓库，找提交历史", True),
    (["wp-login", "wp-admin", "xmlrpc", "wp-content"], "在试 WordPress 后台", True),
    (["phpmyadmin", "adminer"], "在试数据库管理面板", True),
    (["credentials", ".aws", "id_rsa", ".ssh", "authorized_keys"], "在偷 SSH 或云凭据", True),
    (["actions-runner", ".runner", "_work", "_diag", "config.sh"], "在找 CI 运行器令牌", True),
    (["actuator"], "在探 Spring 监控端点", True),
    (["docker-compose", "docker.sock"], "在找容器配置", True),
    (["union", "select ", "sleep(", "1=1", "benchmark(", "concat("], "在试 SQL 注入", True),
    (["../", "etc/passwd", "/proc/self"], "在试目录穿越", True),
]


def verdict(method, path, body, ua):
    p = (path or "").lower()
    b = (body or "").lower()
    u = (ua or "").lower()
    for s in SCANNER_UA:
        if s in u:
            return "已知扫描工具：" + s, True
    for keys, text, hot in RULES:
        for k in keys:
            if k in p:
                return text, hot
    if any(k in b for k in ["<script", "onerror=", "javascript:"]):
        return "在试 XSS 注入", True
    if method == "POST":
        return "提交了表单或数据", False
    if p in ("/", ""):
        return "浏览首页", False
    return "随便试探路径", False


def to_cn(ts):
    try:
        dt = datetime.datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
        return (dt + datetime.timedelta(hours=8)).strftime("%m-%d %H:%M:%S")
    except Exception:
        return ts or ""


ADMIN_CSS = """
body{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;margin:22px;background:#fbfbfb;color:#222;font-size:14px}
h1{font-size:17px;font-weight:600;margin:0 0 6px}
.sub{color:#666;font-size:12px;margin-bottom:14px}
.sub b{color:#1a73e8}
table{border-collapse:collapse;width:100%;background:#fff}
th,td{border:1px solid #e6e6e6;padding:6px 9px;text-align:left;vertical-align:top;font-size:13px}
th{background:#f3f3f3;font-weight:600;white-space:nowrap}
td.ip{font-family:ui-monospace,Menlo,monospace;color:#0b5cad;white-space:nowrap}
td.t{white-space:nowrap;color:#666}
td.path{font-family:ui-monospace,Menlo,monospace;word-break:break-all}
td.ua{color:#888;font-size:12px;max-width:260px;word-break:break-all}
tr.hot td{background:#fff5f5}
.tag{display:inline-block;padding:1px 7px;border-radius:3px;background:#eef3fb;color:#2a5d9f;white-space:nowrap}
tr.hot .tag{background:#fdecea;color:#b3261e}
.empty{color:#999;padding:30px;text-align:center}
"""


@app.route(ADMIN_PATH)
def admin_view():
    if request.args.get("k") != ADMIN_KEY:
        return not_found()

    c = sqlite3.connect(DB_PATH, timeout=5)
    rows = c.execute("SELECT ts,ip,method,path,ua,body FROM hits ORDER BY id DESC LIMIT 300").fetchall()
    total = c.execute("SELECT COUNT(*) FROM hits").fetchone()[0]
    uniq = c.execute("SELECT COUNT(DISTINCT ip) FROM hits").fetchone()[0]
    c.close()

    esc = html_mod.escape
    out = ["<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">",
           "<meta http-equiv=\"refresh\" content=\"15\">",
           "<title>运行日志</title><style>", ADMIN_CSS, "</style></head><body>",
           "<h1>运行日志</h1>",
           "<div class=\"sub\">累计请求 <b>", str(total), "</b> 次 · 独立来源 <b>", str(uniq),
           "</b> 个 · 每 15 秒自动刷新 · 时间为北京时间</div>"]

    if not rows:
        out.append("<div class=\"empty\">还没有人访问过这台机器。</div>")
    else:
        out.append("<table><tr><th>时间</th><th>来源 IP</th><th>方式</th>")
        out.append("<th>请求路径</th><th>系统判断</th><th>客户端标识</th></tr>")
        for ts, ip, method, path, ua, body in rows:
            text, hot = verdict(method, path, body, ua)
            tr_cls = " class=\"hot\"" if hot else ""
            out.append("<tr" + tr_cls + ">")
            out.append("<td class=\"t\">" + esc(to_cn(ts)) + "</td>")
            out.append("<td class=\"ip\">" + esc(ip or "") + "</td>")
            out.append("<td>" + esc(method or "") + "</td>")
            out.append("<td class=\"path\">" + esc((path or "")[:160]) + "</td>")
            out.append("<td><span class=\"tag\">" + esc(text) + "</span></td>")
            out.append("<td class=\"ua\">" + esc((ua or "")[:110]) + "</td>")
            out.append("</tr>")
        out.append("</table>")

    out.append("</body></html>")
    return tx("".join(out), ctype="text/html; charset=utf-8")


@app.route(ADMIN_PATH + ".json")
def admin_json():
    if request.args.get("k") != ADMIN_KEY:
        return not_found()
    c = sqlite3.connect(DB_PATH, timeout=5)
    rows = c.execute("SELECT ts,ip,method,path,ua,body FROM hits ORDER BY id DESC LIMIT 500").fetchall()
    c.close()
    out = []
    for r in rows:
        text, hot = verdict(r[2], r[3], r[5], r[4])
        out.append({"时间": to_cn(r[0]), "来源": r[1], "方式": r[2], "路径": r[3],
                    "判断": text, "高危": hot, "客户端": r[4]})
    return jd(out)


@app.route("/<path:path>")
def catch_all(path):
    return not_found()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 7860)), threaded=True)
