import os
import json
import sqlite3
import datetime
import html as html_mod

from flask import Flask, request, Response, abort

app = Flask(__name__)

KEY = os.environ.get("HONEYPOT_KEY", "honeypot")
DB_PATH = os.environ.get("DB_PATH", "/tmp/hits.db")
NODE = "gpu-node-07"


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
    if request.path.startswith("/_log") or request.path == "/favicon.ico":
        return None
    try:
        ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "").split(",")[0].strip()
        try:
            body = request.get_data(as_text=True)[:1200]
        except Exception:
            body = ""
        save_hit(
            ip,
            request.method,
            request.full_path[:300],
            (request.headers.get("User-Agent") or "")[:250],
            (request.headers.get("Referer") or "")[:200],
            body,
            json.dumps(dict(request.headers), ensure_ascii=False)[:1200],
        )
    except Exception:
        pass
    return None


def j(payload, status=200):
    return Response(json.dumps(payload, ensure_ascii=False), status=status, mimetype="application/json")


def h(tpl, status=200):
    return Response(tpl, status=status, mimetype="text/html")


# ================= AI 训练平台首页 =================

HOME = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Atlas GPU Cluster — Training Console</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif;background:#0b1020;color:#e6edf7}
header{display:flex;align-items:center;justify-content:space-between;padding:14px 28px;border-bottom:1px solid #1e2a44;background:#0e1428}
.brand{font-weight:700;letter-spacing:.5px}.brand span{color:#4dd4ac}
nav a{color:#8fa3c8;text-decoration:none;margin-left:22px;font-size:14px}nav a:hover{color:#4dd4ac}
main{padding:28px}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:16px;margin-top:20px}
.card{background:#111a2f;border:1px solid #1e2a44;border-radius:10px;padding:16px}
.card h3{margin:0 0 10px;font-size:14px;color:#8fa3c8;font-weight:500}
.big{font-size:26px;font-weight:700}.g{color:#4dd4ac}.o{color:#ffb454}
.bar{height:6px;background:#1b2440;border-radius:3px;overflow:hidden;margin-top:10px}
.bar i{display:block;height:100%;background:linear-gradient(90deg,#4dd4ac,#2f80ed)}
table{width:100%;border-collapse:collapse;margin-top:14px;font-size:13px}
td,th{border-bottom:1px solid #1e2a44;padding:8px 6px;text-align:left}th{color:#8fa3c8;font-weight:500}
.tag{font-size:11px;padding:2px 7px;border-radius:99px;background:#1b2440;color:#8fa3c8}
.tag.run{background:#123a2e;color:#4dd4ac}.tag.wait{background:#3a2f12;color:#ffb454}
footer{padding:18px 28px;color:#5c6b88;font-size:12px;border-top:1px solid #1e2a44;margin-top:28px}
</style></head><body>
<header><div class="brand">ATLAS <span>GPU CLUSTER</span></div>
<nav><a href="/lab">JupyterLab</a><a href="/tensorboard/">TensorBoard</a><a href="/metrics">Metrics</a><a href="/api/tags">Ollama</a><a href="/v1/models">API</a></nav></header>
<main>
<div class="grid">
 <div class="card"><h3>GPU Utilization</h3><div class="big g">96%</div><div class="bar"><i style="width:96%"></i></div></div>
 <div class="card"><h3>VRAM (8 × A100 80GB)</h3><div class="big">566 / 640 GB</div><div class="bar"><i style="width:88%"></i></div></div>
 <div class="card"><h3>Running Jobs</h3><div class="big o">3</div><div style="font-size:12px;color:#8fa3c8;margin-top:6px">2 finetune · 1 inference</div></div>
 <div class="card"><h3>Node</h3><div class="big" style="font-size:18px">{{NODE}}</div><div style="font-size:12px;color:#8fa3c8;margin-top:6px">ubuntu 22.04 · CUDA 12.4 · driver 550.54</div></div>
</div>
<h3 style="margin-top:34px;color:#8fa3c8;font-weight:500">Training Jobs</h3>
<table><tr><th>Job</th><th>Model</th><th>GPU</th><th>Step</th><th>Loss</th><th>Status</th></tr>
<tr><td>ft-qwen2.5-72b-lora</td><td>Qwen2.5-72B</td><td>0,1,2,3</td><td>14,208 / 30,000</td><td>0.4127</td><td><span class="tag run">running</span></td></tr>
<tr><td>ft-llama3-70b-sft</td><td>Llama-3.1-70B</td><td>4,5</td><td>8,912 / 20,000</td><td>0.5833</td><td><span class="tag run">running</span></td></tr>
<tr><td>vllm-serving</td><td>Qwen2.5-32B-AWQ</td><td>6,7</td><td>—</td><td>—</td><td><span class="tag run">serving</span></td></tr>
<tr><td>ft-mixtral-8x7b</td><td>Mixtral-8x7B</td><td>—</td><td>queued</td><td>—</td><td><span class="tag wait">pending</span></td></tr>
</table>
</main>
<footer>Atlas Cluster · internal use only · node {{NODE}} · up 216 days</footer>
</body></html>"""


@app.route("/")
def home():
    return h(HOME.replace("{{NODE}}", NODE))


# ================= Jupyter =================

JUPYTER = """<!DOCTYPE html><html><head><meta charset=utf-8><title>JupyterLab</title>
<style>body{margin:0;font-family:-apple-system,sans-serif;background:#0e1116;color:#d6dde6}
#h{background:#1b1f27;padding:8px 16px;font-size:14px;border-bottom:1px solid #2b313b;color:#9aa4b2}
#m{padding:40px;text-align:center}#b{background:#fff;color:#333;max-width:360px;margin:0 auto;padding:26px;border-radius:4px}
input{width:100%;padding:8px;margin:6px 0 14px;border:1px solid #ccc;border-radius:3px}
button{width:100%;padding:9px;background:#f37626;color:#fff;border:none;border-radius:3px;font-size:15px}
</style></head><body><div id=h>JupyterLab &nbsp;·&nbsp; 4.1.6 &nbsp;·&nbsp; {{NODE}}</div>
<div id=m><div id=b><h2 style="margin-top:0">Jupyter Server</h2>
<p style="color:#666;font-size:13px">Password or token:</p>
<form method=post action=/login><input name=password type=password placeholder="Password or token">
<button type=submit>Log in</button></form></div></div></body></html>"""


@app.route("/lab")
@app.route("/tree")
def jupyter():
    return h(JUPYTER.replace("{{NODE}}", NODE))


@app.route("/login", methods=["GET", "POST"])
def jupyter_login():
    if request.method == "POST":
        return h(JUPYTER.replace("{{NODE}}", NODE), status=401)
    return h(JUPYTER.replace("{{NODE}}", NODE))


@app.route("/api/kernels")
def kernels():
    return j([{
        "id": "8f3c1a2e-7b41-4d9a-9e02-5c1b7a0f3e88",
        "name": "python3",
        "last_activity": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "execution_state": "busy",
        "connections": 1,
    }])


@app.route("/api/terminals")
def terminals():
    return j([{"name": "1", "last_activity": "2026-12-20T09:14:33Z"}])


@app.route("/api/status")
def jstatus():
    return j({"started": "2026-05-19T02:11:04Z", "last_activity": "2026-12-21T00:00:00Z",
              "kernels": 1, "connections": 1})


# ================= Ollama =================

OLLAMA_MODELS = {
    "models": [
        {"name": "qwen2.5:72b-instruct-q4_K_M", "model": "qwen2.5:72b-instruct-q4_K_M",
         "size": 47400000000, "digest": "a1b2c3d4e5f6",
         "details": {"format": "gguf", "family": "qwen2", "parameter_size": "72B",
                     "quantization_level": "Q4_K_M"}},
        {"name": "llama3.1:70b", "model": "llama3.1:70b",
         "size": 42900000000, "digest": "0f9e8d7c6b5a",
         "details": {"format": "gguf", "family": "llama", "parameter_size": "70B",
                     "quantization_level": "Q4_0"}},
    ]
}


@app.route("/api/tags")
def ollama_tags():
    return j(OLLAMA_MODELS)


@app.route("/api/ps")
def ollama_ps():
    return j({"models": [{"name": "llama3.1:70b", "size_vram": 42900000000,
                           "expires_at": "2026-12-21T06:00:00Z"}]})


@app.route("/api/generate", methods=["POST"])
def ollama_generate():
    return j({"model": "llama3.1:70b", "response": "", "done": True,
              "error": "model requires more system memory than is available"}, status=500)


@app.route("/api/chat", methods=["POST"])
def ollama_chat():
    return j({"error": "unauthorized: missing api key"}, status=401)


# ================= OpenAI 兼容 =================

@app.route("/v1/models")
def v1_models():
    return j({"object": "list", "data": [
        {"id": "qwen2.5-72b-instruct", "object": "model", "owned_by": "atlas"},
        {"id": "llama-3.1-70b-instruct", "object": "model", "owned_by": "atlas"},
        {"id": "qwen2.5-32b-awq", "object": "model", "owned_by": "atlas"},
    ]})


@app.route("/v1/chat/completions", methods=["POST"])
def v1_chat():
    return j({"error": {"message": "Incorrect API key provided", "type": "invalid_request_error",
                         "code": "invalid_api_key"}}, status=401)


# ================= TensorBoard =================

TB = """<!DOCTYPE html><html><head><meta charset=utf-8><title>TensorBoard</title>
<style>body{margin:0;font-family:-apple-system,sans-serif;background:#fff;color:#333}
#h{background:#ff6f00;color:#fff;padding:10px 18px;font-size:15px}
#c{padding:24px}.p{border:1px solid #e0e0e0;border-radius:4px;padding:14px;margin-bottom:12px}
</style></head><body><div id=h>TensorBoard &nbsp;·&nbsp; runs/</div><div id=c>
<div class=p><b>ft-qwen2.5-72b-lora</b><br><span style="color:#888;font-size:13px">loss 0.4127 · lr 2e-5 · step 14208 · gpu 0,1,2,3</span></div>
<div class=p><b>ft-llama3-70b-sft</b><br><span style="color:#888;font-size:13px">loss 0.5833 · lr 1e-5 · step 8912 · gpu 4,5</span></div>
<div class=p><b>eval-qwen2.5-32b</b><br><span style="color:#888;font-size:13px">acc 0.7812 · step 3000</span></div>
</div></body></html>"""


@app.route("/tensorboard/", defaults={"sub": ""})
@app.route("/tensorboard/<path:sub>")
def tensorboard(sub):
    return h(TB)


# ================= Prometheus =================

@app.route("/metrics")
def metrics():
    now = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    body = f"""# HELP nvidia_gpu_utilization GPU utilization percent
# TYPE nvidia_gpu_utilization gauge
nvidia_gpu_utilization{{gpu="0",name="NVIDIA A100-SXM4-80GB",node="{NODE}"}} 98
nvidia_gpu_utilization{{gpu="1",name="NVIDIA A100-SXM4-80GB",node="{NODE}"}} 96
nvidia_gpu_utilization{{gpu="2",name="NVIDIA A100-SXM4-80GB",node="{NODE}"}} 97
nvidia_gpu_utilization{{gpu="3",name="NVIDIA A100-SXM4-80GB",node="{NODE}"}} 95
# HELP nvidia_gpu_memory_used_bytes VRAM used
# TYPE nvidia_gpu_memory_used_bytes gauge
nvidia_gpu_memory_used_bytes{{gpu="0",node="{NODE}"}} 74300000000
nvidia_gpu_memory_used_bytes{{gpu="1",node="{NODE}"}} 72100000000
# HELP nvidia_gpu_temperature_celsius GPU temp
# TYPE nvidia_gpu_temperature_celsius gauge
nvidia_gpu_temperature_celsius{{gpu="0",node="{NODE}"}} 71
nvidia_gpu_temperature_celsius{{gpu="1",node="{NODE}"}} 69
# HELP node_load1 system load
# TYPE node_load1 gauge
node_load1 {88.4}
# HELP training_step_current current global step
# TYPE training_step_current gauge
training_step_current{{job="ft-qwen2.5-72b-lora"}} 14208
# HELP scrape_timestamp last scrape
# TYPE scrape_timestamp gauge
scrape_timestamp {now}
"""
    return Response(body, mimetype="text/plain; version=0.0.4")


@app.route("/nvidia-smi")
def nvidia_smi():
    return Response("""+-----------------------------------------------------------------------------------------+
| NVIDIA-SMI 550.54.15   Driver Version: 550.54.15   CUDA Version: 12.4                    |
|-----------------------------------------+------------------------+----------------------+
| GPU  Name                 Persistence-M | Bus-Id          Disp.A | Volatile Uncorr. ECC |
| Fan  Temp   Perf          Pwr:Usage/Cap |           Memory-Usage | GPU-Util  Compute M. |
|=========================================+========================+======================|
|   0  NVIDIA A100-SXM4-80GB          On  |   00000000:07:00.0 Off |                    0 |
| N/A   71C    P0            398W / 400W |   70838MiB / 81920MiB |     98%      Default |
+-----------------------------------------+------------------------+----------------------+
""", mimetype="text/plain")


# ================= 其他诱饵 =================

FAKE_ENV = """APP_NAME=Laravel
APP_ENV=production
APP_KEY=base64:ZmFrZS1rZXktZm9yLWhvbmV5cG90LW9ubHk=
DB_CONNECTION=mysql
DB_HOST=10.20.30.41
DB_PORT=3306
DB_DATABASE=production
DB_USERNAME=root
DB_PASSWORD=root123
HF_TOKEN=hf_fakeTokenForDecoyOnly0000000000
WANDB_API_KEY=fakeWandbKeyForDecoy0000
AWS_ACCESS_KEY_ID=AKIAFAKEKEYFORDECOY000
AWS_SECRET_ACCESS_KEY=fakeSecretKeyForDecoyOnlyDoNotUse0000000
"""

GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
[remote "origin"]
\turl = https://gitlab.company-internal.cn/ml-platform/train-pipeline.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[user]
\tname = deploy
\temail = deploy@company-internal.cn
"""

SERVER_STATUS = """<html><head><title>Apache Server Status</title></head><body>
<h1>Apache Server Status</h1>
<dl><dt>Server Version: Apache/2.4.41 (Ubuntu)</dt>
<dt>Server uptime: 216 days 6 hours 51 minutes</dt>
<dt>Total accesses: 1843201 - Total Traffic: 12.4 GB</dt></dl></body></html>"""

ACTUATOR_ENV = json.dumps({
    "activeProfiles": ["prod"],
    "propertySources": [{"name": "systemEnvironment", "properties": {
        "MYSQL_HOST": {"value": "10.20.30.41"},
        "MYSQL_PASSWORD": {"value": "My5ql@2024#prod"},
        "HF_TOKEN": {"value": "hf_fakeTokenForDecoyOnly0000000000"},
        "JWT_SECRET": {"value": "f4k3-jwt-secret-decoy"},
    }}],
}, ensure_ascii=False, indent=2)

MLFLOW = json.dumps({"experiments": [
    {"experiment_id": "1", "name": "ft-qwen2.5-72b-lora", "lifecycle_stage": "active"},
    {"experiment_id": "2", "name": "ft-llama3-70b-sft", "lifecycle_stage": "active"},
]}, ensure_ascii=False)

DECOYS = {
    ".env": ("text/plain", lambda: FAKE_ENV),
    ".git/config": ("text/plain", lambda: GIT_CONFIG),
    ".git/HEAD": ("text/plain", lambda: "ref: refs/heads/main\n"),
    "server-status": ("text/html", lambda: SERVER_STATUS),
    "actuator/env": ("application/json", lambda: ACTUATOR_ENV),
    "actuator/health": ("application/json", lambda: '{"status":"UP"}'),
    "api/2.0/mlflow/experiments/list": ("application/json", lambda: MLFLOW),
    "swagger-ui.html": ("text/html", lambda: "<html><body><h2>Swagger UI</h2><a href=/v2/api-docs>/v2/api-docs</a></body></html>"),
    "v2/api-docs": ("application/json", lambda: json.dumps({"swagger": "2.0", "info": {"title": "Atlas Serving API", "version": "1.4.2"}})),
}

WP_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Log In ‹ Atlas Blog — WordPress</title>
<style>body{background:#f0f0f1;font-family:-apple-system,sans-serif}#login{width:320px;margin:8% auto;background:#fff;border:1px solid #c3c4c7;padding:26px 24px}
input{width:100%;box-sizing:border-box;margin:6px 0 16px;padding:6px 8px;border:1px solid #8c8f94;border-radius:4px}
input[type=submit]{background:#2271b1;color:#fff;border:none;padding:8px;border-radius:4px}
</style></head><body><div id="login"><h1 style="font-size:20px;text-align:center">Atlas Blog</h1>
<form method=post action=/wp-login.php><label>Username or Email Address<input name=log></label>
<label>Password<input name=pwd type=password></label><input type=submit value="Log In"></form></div></body></html>"""


@app.route("/wp-login.php", methods=["GET", "POST"])
def wp_login():
    return h(WP_PAGE, status=200 if request.method == "GET" else 200)


@app.route("/phpmyadmin/", defaults={"sub": ""})
@app.route("/phpmyadmin/<path:sub>")
def fake_pma(sub):
    return h("<html><body><h2>phpMyAdmin 5.2.1</h2><form method=post>\n"
             "Username <input name=pma_username><br>Password <input name=pma_password type=password>\n"
             "<input type=submit value=Go></form></body></html>")


@app.route("/adminer.php", methods=["GET", "POST"])
def fake_adminer():
    return h("<html><body><h1>Adminer 4.8.1</h1><form method=post>\n"
             "Server <input name=auth[server] value=localhost>\nUsername <input name=auth[username]>\n"
             "Password <input name=auth[password] type=password><input type=submit value=Login></form></body></html>")


# ================= 日志 =================

@app.route("/_log")
def log_view():
    if request.args.get("key") != KEY:
        abort(404)
    c = sqlite3.connect(DB_PATH, timeout=5)
    rows = c.execute("SELECT ts,ip,method,path,ua,body FROM hits ORDER BY id DESC LIMIT 500").fetchall()
    total = c.execute("SELECT COUNT(*) FROM hits").fetchone()[0]
    uniq = c.execute("SELECT COUNT(DISTINCT ip) FROM hits").fetchone()[0]
    top = c.execute("SELECT path,COUNT(*) n FROM hits GROUP BY path ORDER BY n DESC LIMIT 12").fetchall()
    top_ip = c.execute("SELECT ip,COUNT(*) n FROM hits GROUP BY ip ORDER BY n DESC LIMIT 10").fetchall()
    c.close()

    esc = html_mod.escape
    buf = [
        "<!DOCTYPE html><html><head><meta charset=utf-8>",
        "<meta http-equiv=refresh content=30>",
        "<title>Honeypot Log</title>",
        "<style>body{font-family:ui-monospace,Menlo,monospace;background:#0e1116;color:#d6dde6;padding:18px}",
        "table{border-collapse:collapse;width:100%;font-size:12px}",
        "td,th{border-bottom:1px solid #263041;padding:4px 6px;text-align:left;vertical-align:top}",
        "th{color:#6cc7ff;position:sticky;top:0;background:#0e1116}",
        ".ip{color:#ffcc66} .p{color:#8ee08e} .k{color:#ff9c9c} .dim{color:#7b8794}",
        "h1{font-size:16px;color:#6cc7ff;margin:0 0 8px}",
        ".card{background:#151b24;border:1px solid #263041;padding:10px 14px;margin-bottom:14px;border-radius:6px}",
        "</style></head><body>",
        "<h1>🍯 Atlas GPU Honeypot · 实时日志</h1>",
        f"<div class=card>总请求 <b>{total}</b> · 独立 IP <b>{uniq}</b> · 30 秒自动刷新 · UTC</div>",
        "<div class=card><b>热门路径</b><br>",
    ]
    for p, n in top:
        buf.append(f"<span class=p>{esc(p)}</span> <span class=dim>×{n}</span><br>")
    buf.append("</div><div class=card><b>最活跃 IP</b><br>")
    for ip, n in top_ip:
        buf.append(f"<span class=ip>{esc(ip)}</span> <span class=dim>×{n}</span><br>")
    buf.append("</div><table><tr><th>时间(UTC)</th><th>IP</th><th>方法</th><th>路径</th><th>UA</th><th>Body</th></tr>")
    for ts, ip, method, path, ua, body in rows:
        buf.append(
            "<tr><td class=dim>{}</td><td class=ip>{}</td><td>{}</td><td class=p>{}</td>"
            "<td class=dim>{}</td><td class=k>{}</td></tr>".format(
                esc(ts or ""), esc(ip or ""), esc(method or ""), esc(path or ""),
                esc((ua or "")[:110]), esc((body or "")[:150]),
            )
        )
    buf.append("</table></body></html>")
    return h("".join(buf))


@app.route("/_log.json")
def log_json():
    if request.args.get("key") != KEY:
        abort(404)
    c = sqlite3.connect(DB_PATH, timeout=5)
    rows = c.execute("SELECT ts,ip,method,path,ua,body FROM hits ORDER BY id DESC LIMIT 500").fetchall()
    c.close()
    payload = [{"ts": r[0], "ip": r[1], "method": r[2], "path": r[3], "ua": r[4], "body": r[5]} for r in rows]
    return j(payload)


@app.route("/<path:path>")
def catch_all(path):
    key = path.strip("/")
    if key in DECOYS:
        ctype, fn = DECOYS[key]
        return Response(fn(), mimetype=ctype)
    return Response(
        "<!DOCTYPE html><html><head><title>404 Not Found</title></head>"
        "<body><h1>Not Found</h1><p>The requested URL was not found on this server.</p>"
        "<hr><address>Apache/2.4.41 (Ubuntu) Server</address></body></html>",
        status=404,
        mimetype="text/html",
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 7860)))
