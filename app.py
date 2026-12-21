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
            ip, request.method, request.full_path[:300],
            (request.headers.get("User-Agent") or "")[:250],
            (request.headers.get("Referer") or "")[:200],
            body, json.dumps(dict(request.headers), ensure_ascii=False)[:1200],
        )
    except Exception:
        pass
    return None


def jd(payload, status=200):
    return Response(json.dumps(payload, ensure_ascii=False), status=status, mimetype="application/json")


def tx(body, status=200, ctype="text/html; charset=utf-8"):
    return Response(body, status=status, mimetype=ctype)


INDEX_TPL = """<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html><head><title>Index of {path}</title></head>
<body><h1>Index of {path}</h1>
<pre><img src="/icons/blank.gif" alt="Icon "> <a href="?C=N;O=D">Name</a>                    <a href="?C=M;O=A">Last modified</a>      <a href="?C=S;O=A">Size</a>  <a href="?C=D;O=A">Description</a><hr>
{rows}<hr></pre>
<address>Apache/2.4.41 (Ubuntu) Server at {node} Port 80</address>
</body></html>"""

ROOT_ROWS = """<img src="/icons/back.gif" alt="[PARENTDIR]"> <a href="/">Parent Directory</a>                             -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="/runs/">runs/</a>                   2026-12-20 09:14    -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="/checkpoints/">checkpoints/</a>            2026-12-19 22:03    -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="/models/">models/</a>                  2026-12-18 11:47    -   
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/train.py">train.py</a>                 2026-11-02 14:22  8.4K  
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/requirements.txt">requirements.txt</a>         2026-11-02 14:20  2.1K  
<img src="/icons/unknown.gif" alt="[   ]"> <a href="/.env">.env</a>                    2026-10-11 03:41  612   
<img src="/icons/text.gif" alt="[TXT]"> <a href="/nvidia-smi">nvidia-smi</a>               2026-12-21 00:03  1.2K  
"""

SUB_ROWS = """<img src="/icons/back.gif" alt="[PARENTDIR]"> <a href="/">Parent Directory</a>                             -   
<img src="/icons/folder.gif" alt="[DIR]"> <a href="#">epoch_3/</a>                 2026-12-20 09:14    -   
<img src="/icons/unknown.gif" alt="[   ]"> <a href="#">adapter_model.safetensors</a> 2026-12-20 08:52  1.4G  
<img src="/icons/unknown.gif" alt="[   ]"> <a href="#">trainer_state.json</a>        2026-12-20 08:52  386K  
"""


@app.route("/")
def index():
    return tx(INDEX_TPL.format(path="/", rows=ROOT_ROWS, node=NODE))


@app.route("/runs/", defaults={"sub": ""})
@app.route("/runs/<path:sub>")
def runs(sub):
    return tx(INDEX_TPL.format(path="/runs/", rows=SUB_ROWS, node=NODE))


@app.route("/checkpoints/", defaults={"sub": ""})
@app.route("/checkpoints/<path:sub>")
def checkpoints(sub):
    return tx(INDEX_TPL.format(path="/checkpoints/", rows=SUB_ROWS, node=NODE))


@app.route("/models/", defaults={"sub": ""})
@app.route("/models/<path:sub>")
def models_dir(sub):
    return tx(INDEX_TPL.format(path="/models/", rows=SUB_ROWS, node=NODE))


JUP = """<!DOCTYPE html><html><head><title>Jupyter Server</title></head><body>
<h2>Jupyter Server</h2>
<p>Password or token:</p>
<form method="post" action="/login">
<input type="password" name="password" size="30">
<input type="submit" value="Log in">
</form>
<hr><p>JupyterLab 4.1.6</p>
</body></html>"""


@app.route("/lab")
@app.route("/tree")
def lab():
    return tx(JUP)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        return tx(JUP, status=401)
    return tx(JUP)


@app.route("/api/kernels")
def kernels():
    return jd([{
        "id": "8f3c1a2e-7b41-4d9a-9e02-5c1b7a0f3e88",
        "name": "python3",
        "last_activity": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "execution_state": "busy",
        "connections": 1,
    }])


@app.route("/api/terminals")
def terminals():
    return jd([{"name": "1", "last_activity": "2026-12-20T09:14:33Z"}])


@app.route("/api/status")
def jstatus():
    return jd({"started": "2026-05-19T02:11:04Z", "kernels": 1, "connections": 1})


@app.route("/api/tags")
def ollama_tags():
    return jd({"models": [
        {"name": "qwen2.5:72b-instruct-q4_K_M", "model": "qwen2.5:72b-instruct-q4_K_M",
         "size": 47400000000, "digest": "a1b2c3d4e5f6",
         "details": {"format": "gguf", "family": "qwen2", "parameter_size": "72B",
                     "quantization_level": "Q4_K_M"}},
        {"name": "llama3.1:70b", "model": "llama3.1:70b",
         "size": 42900000000, "digest": "0f9e8d7c6b5a",
         "details": {"format": "gguf", "family": "llama", "parameter_size": "70B",
                     "quantization_level": "Q4_0"}},
    ]})


@app.route("/api/ps")
def ollama_ps():
    return jd({"models": [{"name": "llama3.1:70b", "size_vram": 42900000000,
                           "expires_at": "2026-12-21T06:00:00Z"}]})


@app.route("/api/generate", methods=["POST"])
def ollama_generate():
    return jd({"error": "model requires more system memory than is available"}, status=500)


@app.route("/api/chat", methods=["POST"])
def ollama_chat():
    return jd({"error": "unauthorized: missing api key"}, status=401)


@app.route("/v1/models")
def v1_models():
    return jd({"object": "list", "data": [
        {"id": "qwen2.5-72b-instruct", "object": "model", "owned_by": "atlas"},
        {"id": "llama-3.1-70b-instruct", "object": "model", "owned_by": "atlas"},
    ]})


@app.route("/v1/chat/completions", methods=["POST"])
def v1_chat():
    return jd({"error": {"message": "Incorrect API key provided",
                         "type": "invalid_request_error", "code": "invalid_api_key"}}, status=401)


@app.route("/tensorboard/", defaults={"sub": ""})
@app.route("/tensorboard/<path:sub>")
def tensorboard(sub):
    return tx("<!DOCTYPE html><html><head><title>TensorBoard</title></head><body>"
              "<h2>TensorBoard</h2><ul>"
              "<li>ft-qwen2.5-72b-lora &mdash; loss 0.4127, step 14208</li>"
              "<li>ft-llama3-70b-sft &mdash; loss 0.5833, step 8912</li>"
              "<li>eval-qwen2.5-32b &mdash; acc 0.7812</li>"
              "</ul></body></html>")


@app.route("/metrics")
def metrics():
    now = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    return tx(
        "# HELP nvidia_gpu_utilization GPU utilization percent\n"
        "# TYPE nvidia_gpu_utilization gauge\n"
        f'nvidia_gpu_utilization{{gpu="0",name="NVIDIA A100-SXM4-80GB",node="{NODE}"}} 98\n'
        f'nvidia_gpu_utilization{{gpu="1",name="NVIDIA A100-SXM4-80GB",node="{NODE}"}} 96\n'
        "# HELP nvidia_gpu_memory_used_bytes VRAM used\n"
        "# TYPE nvidia_gpu_memory_used_bytes gauge\n"
        f'nvidia_gpu_memory_used_bytes{{gpu="0",node="{NODE}"}} 74300000000\n'
        "# HELP node_load1 system load\n"
        "# TYPE node_load1 gauge\n"
        "node_load1 88.4\n"
        "# HELP training_step_current current global step\n"
        "# TYPE training_step_current gauge\n"
        'training_step_current{job="ft-qwen2.5-72b-lora"} 14208\n'
        f"scrape_timestamp {now}\n",
        ctype="text/plain; version=0.0.4",
    )


@app.route("/nvidia-smi")
def nvidia_smi():
    return tx(
        "+-----------------------------------------------------------------------------------------+\n"
        "| NVIDIA-SMI 550.54.15   Driver Version: 550.54.15   CUDA Version: 12.4                    |\n"
        "|-----------------------------------------+------------------------+----------------------+\n"
        "| GPU  Name                 Persistence-M | Bus-Id          Disp.A | Volatile Uncorr. ECC |\n"
        "| Fan  Temp   Perf          Pwr:Usage/Cap |           Memory-Usage | GPU-Util  Compute M. |\n"
        "|=========================================+========================+======================|\n"
        "|   0  NVIDIA A100-SXM4-80GB          On  |   00000000:07:00.0 Off |                    0 |\n"
        "| N/A   71C    P0            398W / 400W |   70838MiB / 81920MiB |     98%      Default |\n"
        "+-----------------------------------------+------------------------+----------------------+\n",
        ctype="text/plain; charset=utf-8",
    )


FAKE_ENV = """APP_ENV=production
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
"""


@app.route("/.env")
def env_file():
    return tx(FAKE_ENV, ctype="text/plain; charset=utf-8")


@app.route("/.git/config")
def git_config():
    return tx(GIT_CONFIG, ctype="text/plain; charset=utf-8")


@app.route("/.git/HEAD")
def git_head():
    return tx("ref: refs/heads/main\n", ctype="text/plain; charset=utf-8")


@app.route("/train.py")
def train_py():
    return tx("""import torch
from transformers import AutoModelForCausalLM, AutoTokenizer, TrainingArguments

MODEL = "Qwen/Qwen2.5-72B"
OUTPUT = "./checkpoints/qwen2.5-72b-lora"

def main():
    tok = AutoTokenizer.from_pretrained(MODEL, trust_remote_code=True)
    model = AutoModelForCausalLM.from_pretrained(MODEL, torch_dtype=torch.bfloat16)
    args = TrainingArguments(output_dir=OUTPUT, per_device_train_batch_size=1,
                             gradient_accumulation_steps=16, learning_rate=2e-5,
                             num_train_epochs=3, bf16=True, logging_steps=10)
    print(args)

if __name__ == "__main__":
    main()
""", ctype="text/plain; charset=utf-8")


@app.route("/requirements.txt")
def req_txt():
    return tx("torch==2.4.1\ntransformers==4.45.2\npeft==0.13.2\ndatasets==3.0.1\n"
              "accelerate==1.0.1\nvllm==0.6.3\ntensorboard==2.17.1\n",
              ctype="text/plain; charset=utf-8")


@app.route("/wp-login.php", methods=["GET", "POST"])
def wp_login():
    return tx("<!DOCTYPE html><html><head><title>Log In</title></head><body>\n"
              "<h2>Atlas Blog</h2>\n"
              "<form method=\"post\" action=\"/wp-login.php\">\n"
              "Username or Email Address <input type=\"text\" name=\"log\"><br>\n"
              "Password <input type=\"password\" name=\"pwd\"><br>\n"
              "<input type=\"submit\" value=\"Log In\">\n"
              "</form></body></html>")


@app.route("/phpmyadmin/", defaults={"sub": ""})
@app.route("/phpmyadmin/<path:sub>")
def pma(sub):
    return tx("<html><body><h3>phpMyAdmin 5.2.1</h3><form method=\"post\">\n"
              "Username <input name=\"pma_username\"><br>\n"
              "Password <input name=\"pma_password\" type=\"password\"><br>\n"
              "<input type=\"submit\" value=\"Go\"></form></body></html>")


@app.route("/adminer.php", methods=["GET", "POST"])
def adminer():
    return tx("<html><body><h3>Adminer 4.8.1</h3><form method=\"post\">\n"
              "Server <input name=\"auth[server]\" value=\"localhost\"><br>\n"
              "Username <input name=\"auth[username]\"><br>\n"
              "Password <input name=\"auth[password]\" type=\"password\"><br>\n"
              "<input type=\"submit\" value=\"Login\"></form></body></html>")


@app.route("/actuator/env")
def actuator_env():
    return jd({"activeProfiles": ["prod"], "propertySources": [{"name": "systemEnvironment", "properties": {
        "MYSQL_HOST": {"value": "10.20.30.41"},
        "MYSQL_PASSWORD": {"value": "My5ql@2024#prod"},
        "HF_TOKEN": {"value": "hf_fakeTokenForDecoyOnly0000000000"},
    }}]})


LOG_CSS = ("table{border-collapse:collapse;font-size:12px}"
           "td,th{border:1px solid #ccc;padding:3px 5px;text-align:left;vertical-align:top}")


@app.route("/_log")
def log_view():
    if request.args.get("key") != KEY:
        abort(404)
    c = sqlite3.connect(DB_PATH, timeout=5)
    rows = c.execute("SELECT ts,ip,method,path,ua,body FROM hits ORDER BY id DESC LIMIT 500").fetchall()
    total = c.execute("SELECT COUNT(*) FROM hits").fetchone()[0]
    uniq = c.execute("SELECT COUNT(DISTINCT ip) FROM hits").fetchone()[0]
    top = c.execute("SELECT path,COUNT(*) n FROM hits GROUP BY path ORDER BY n DESC LIMIT 10").fetchall()
    c.close()

    esc = html_mod.escape
    out = ["<!DOCTYPE html><html><head><meta charset=utf-8>",
           "<meta http-equiv=refresh content=20>",
           f"<title>honeypot log</title><style>{LOG_CSS}</style></head><body>",
           f"<p>total <b>{total}</b> | unique ip <b>{uniq}</b> | refresh 20s | utc</p>",
           "<p>top paths: "]
    for p, n in top:
        out.append(f"{esc(p)}({n}) ")
    out.append("</p><table><tr><th>time</th><th>ip</th><th>method</th><th>path</th><th>ua</th><th>body</th></tr>")
    for ts, ip, method, path, ua, body in rows:
        out.append("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            esc(ts or ""), esc(ip or ""), esc(method or ""), esc(path or ""),
            esc((ua or "")[:90]), esc((body or "")[:120])))
    out.append("</table></body></html>")
    return tx("".join(out))


@app.route("/_log.json")
def log_json():
    if request.args.get("key") != KEY:
        abort(404)
    c = sqlite3.connect(DB_PATH, timeout=5)
    rows = c.execute("SELECT ts,ip,method,path,ua,body FROM hits ORDER BY id DESC LIMIT 500").fetchall()
    c.close()
    return jd([{"ts": r[0], "ip": r[1], "method": r[2], "path": r[3], "ua": r[4], "body": r[5]} for r in rows])


@app.route("/<path:path>")
def catch_all(path):
    return tx("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
              "<html><head><title>404 Not Found</title></head><body>\n"
              "<h1>Not Found</h1>\n"
              "<p>The requested URL was not found on this server.</p>\n"
              "<hr><address>Apache/2.4.41 (Ubuntu) Server</address>\n"
              "</body></html>\n", status=404)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 7860)))
