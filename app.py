import os
import json
import sqlite3
import datetime
import html as html_mod

from flask import Flask, request, Response, abort

app = Flask(__name__)

KEY = os.environ.get("HONEYPOT_KEY", "honeypot")
DB_PATH = os.environ.get("DB_PATH", "/tmp/hits.db")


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
            body = request.get_data(as_text=True)[:800]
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


# ---------------- 诱饵页面 ----------------

WP_PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>\u767b\u5f55 \u2039 \u7ad9\u70b9\u540d \u2014 WordPress</title>
<style>
body{background:#f0f0f1;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;margin:0}
#login{width:320px;margin:8% auto;background:#fff;border:1px solid #c3c4c7;padding:26px 24px;box-shadow:0 1px 3px rgba(0,0,0,.04)}
h1{font-size:20px;text-align:center;margin:0 0 24px}
h1 a{color:#1d2327;text-decoration:none}
label{display:block;font-size:14px;margin-bottom:16px;color:#1d2327}
input[type=text],input[type=password]{width:100%;box-sizing:border-box;margin-top:6px;padding:6px 8px;border:1px solid #8c8f94;border-radius:4px;font-size:14px}
input[type=submit]{width:100%;background:#2271b1;border:none;color:#fff;padding:8px;border-radius:4px;font-size:14px;cursor:pointer}
.err{background:#fcf0f1;border-left:4px solid #d63638;padding:10px;font-size:13px;margin-bottom:16px}
</style>
</head>
<body class="login login-action-login wp-core-ui">
<div id="login">
<h1><a href="/">\u7ad9\u70b9\u540d</a></h1>
__MSG__
<form name="loginform" id="loginform" action="/wp-login.php" method="post">
<label>\u7528\u6237\u540d\u6216\u7535\u5b50\u90ae\u4ef6\u5730\u5740
<input type="text" name="log" id="user_login" value="" size="20"></label>
<label>\u5bc6\u7801
<input type="password" name="pwd" id="user_pass" value="" size="20"></label>
<input type="submit" name="wp-submit" id="wp-submit" value="\u767b\u5f55">
</form>
</div>
</body>
</html>"""


def wp_page(msg=""):
    block = '<div class="err">' + msg + '</div>' if msg else ""
    return WP_PAGE.replace("__MSG__", block)


@app.route("/wp-login.php", methods=["GET", "POST"])
def wp_login():
    if request.method == "POST":
        return Response(
            wp_page("\u9519\u8bef\uff1a\u7528\u6237\u540d\u6216\u5bc6\u7801\u4e0d\u6b63\u786e\u3002"),
            mimetype="text/html",
        )
    return Response(wp_page(), mimetype="text/html")


@app.route("/wp-admin/", defaults={"sub": ""})
@app.route("/wp-admin/<path:sub>")
def wp_admin(sub):
    return Response(wp_page(), mimetype="text/html")


FAKE_ENV = """APP_NAME=Laravel
APP_ENV=production
APP_KEY=base64:ZmFrZS1rZXktZm9yLWhvbmV5cG90LW9ubHk=
DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=production
DB_USERNAME=root
DB_PASSWORD=root123
AWS_ACCESS_KEY_ID=AKIAFAKEKEYFORDECOY000
AWS_SECRET_ACCESS_KEY=fakeSecretKeyForDecoyOnlyDoNotUse0000000
MAIL_MAILER=smtp
MAIL_HOST=smtp.exmail.qq.com
REDIS_HOST=127.0.0.1
REDIS_PASSWORD=null
"""

GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = https://gitlab.company-internal.cn/ops/production-api.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "master"]
\tremote = origin
\tmerge = refs/heads/master
[user]
\tname = deploy
\temail = deploy@company-internal.cn
"""

SERVER_STATUS = """<html><head><title>Apache Server Status</title></head><body>
<h1>Apache Server Status for localhost</h1>
<dl><dt>Server Version: Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f</dt>
<dt>Server MPM: prefork</dt><dt>Server Built: 2024-11-05T10:12:33</dt></dl>
<hr><dl><dt>Current Time: __NOW__</dt>
<dt>Restart Time: 2025-01-08 03:12:41</dt>
<dt>Parent Server Config. Generation: 3</dt>
<dt>Server uptime: 218 days 6 hours 51 minutes 12 seconds</dt>
<dt>Total accesses: 1843201 - Total Traffic: 12.4 GB</dt>
<dt>CPU Usage: u122.4 s31.2 cu0 cs0 - .0813% CPU load</dt>
<dt>2.3 requests/sec - 16.1 kB/second - 7.0 kB/request</dt></dl><hr>
<table><tr><th>Srv</th><th>PID</th><th>Acc</th><th>M</th><th>CPU</th><th>SS</th><th>Req</th><th>Conn</th><th>Child</th><th>Slot</th><th>Client</th><th>VHost</th><th>Request</th></tr>
<tr><td>0-0</td><td>21471</td><td>0/12/3812</td><td>W</td><td>0.00</td><td>1</td><td>0</td><td>0.0</td><td>0.00</td><td>0.00</td><td>10.0.2.15</td><td>default</td><td>GET /health HTTP/1.1</td></tr>
</table></body></html>"""

ACTUATOR_ENV = json.dumps({
    "activeProfiles": ["prod"],
    "propertySources": [
        {"name": "systemEnvironment", "properties": {
            "MYSQL_HOST": {"value": "10.20.30.41"},
            "MYSQL_USER": {"value": "app_rw"},
            "MYSQL_PASSWORD": {"value": "My5ql@2024#prod"},
            "REDIS_HOST": {"value": "10.20.30.42"},
            "JWT_SECRET": {"value": "f4k3-jwt-secret-decoy"},
            "OSS_ACCESS_KEY": {"value": "LTAI5tFakeDecoyKey0000"},
        }},
    ],
}, ensure_ascii=False, indent=2)

SWAGGER = """<!DOCTYPE html><html><head><title>Swagger UI</title></head><body>
<div id="swagger-ui"><h2>Swagger UI</h2>
<p>Explore the API endpoints: <a href="/v2/api-docs">/v2/api-docs</a></p></div>
</body></html>"""

API_DOCS = json.dumps({
    "swagger": "2.0",
    "info": {"title": "Internal Admin API", "version": "1.4.2"},
    "host": "api.internal.local",
    "basePath": "/api",
    "paths": {
        "/user/list": {"get": {"summary": "\u7528\u6237\u5217\u8868"}},
        "/user/login": {"post": {"summary": "\u767b\u5f55"}},
        "/admin/backup": {"post": {"summary": "\u5907\u4efd\u6570\u636e\u5e93"}},
    },
}, ensure_ascii=False, indent=2)

DECOYS = {
    ".env": ("text/plain", lambda: FAKE_ENV),
    ".git/config": ("text/plain", lambda: GIT_CONFIG),
    ".git/HEAD": ("text/plain", lambda: "ref: refs/heads/master\n"),
    "server-status": ("text/html", lambda: SERVER_STATUS.replace("__NOW__", str(datetime.datetime.now()))),
    "actuator/env": ("application/json", lambda: ACTUATOR_ENV),
    "actuator/health": ("application/json", lambda: '{"status":"UP"}'),
    "swagger-ui.html": ("text/html", lambda: SWAGGER),
    "v2/api-docs": ("application/json", lambda: API_DOCS),
}


@app.route("/phpmyadmin/", defaults={"sub": ""})
@app.route("/phpmyadmin/<path:sub>")
def fake_pma(sub):
    return Response(
        "<html><body><h2>phpMyAdmin 5.2.1</h2><form method=post action=/phpmyadmin/index.php>\n"
        "\u7528\u6237\u540d <input name=pma_username><br>\u5bc6\u7801 <input name=pma_password type=password><br>"
        "<input type=submit value=\u767b\u5f55></form></body></html>",
        mimetype="text/html",
    )


@app.route("/adminer.php", methods=["GET", "POST"])
def fake_adminer():
    return Response(
        "<html><body><h1>Adminer 4.8.1</h1><form method=post>\n"
        "\u670d\u52a1\u5668 <input name=auth[server] value=localhost>\n"
        "\u7528\u6237\u540d <input name=auth[username]>\n\u5bc6\u7801 <input name=auth[password] type=password>\n"
        "<input type=submit value=\u767b\u5f55></form></body></html>",
        mimetype="text/html",
    )


@app.route("/console/login/LoginForm.jsp")
def fake_weblogic():
    return Response(
        "<html><head><title>Oracle WebLogic Server Administration Console</title></head>"
        "<body><h1>Welcome to WebLogic Server 12.2.1.4</h1>"
        "<form method=post action=/console/login/LoginForm.jsp>"
        "\u7528\u6237\u540d <input name=j_username> \u5bc6\u7801 <input name=j_password type=password>"
        "<input type=submit value=\u767b\u5f55></form></body></html>",
        mimetype="text/html",
    )


@app.route("/_log")
def log_view():
    if request.args.get("key") != KEY:
        abort(404)
    c = sqlite3.connect(DB_PATH, timeout=5)
    rows = c.execute(
        "SELECT ts,ip,method,path,ua,body FROM hits ORDER BY id DESC LIMIT 500"
    ).fetchall()
    total = c.execute("SELECT COUNT(*) FROM hits").fetchone()[0]
    uniq = c.execute("SELECT COUNT(DISTINCT ip) FROM hits").fetchone()[0]
    top = c.execute(
        "SELECT path,COUNT(*) n FROM hits GROUP BY path ORDER BY n DESC LIMIT 12"
    ).fetchall()
    top_ip = c.execute(
        "SELECT ip,COUNT(*) n FROM hits GROUP BY ip ORDER BY n DESC LIMIT 10"
    ).fetchall()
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
        "h1{font-size:16px;color:#6cc7ff;margin:0 0 8px} .card{background:#151b24;border:1px solid #263041;padding:10px 14px;margin-bottom:14px;border-radius:6px}",
        "</style></head><body>",
        "<h1>🍯 Web Honeypot 实时日志</h1>",
        f"<div class=card>总请求 <b>{total}</b> · 独立 IP <b>{uniq}</b> · 30 秒自动刷新 · UTC 时间</div>",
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
    return Response("".join(buf), mimetype="text/html")


@app.route("/_log.json")
def log_json():
    if request.args.get("key") != KEY:
        abort(404)
    c = sqlite3.connect(DB_PATH, timeout=5)
    rows = c.execute(
        "SELECT ts,ip,method,path,ua,body FROM hits ORDER BY id DESC LIMIT 500"
    ).fetchall()
    c.close()
    payload = [
        {"ts": r[0], "ip": r[1], "method": r[2], "path": r[3], "ua": r[4], "body": r[5]}
        for r in rows
    ]
    return Response(json.dumps(payload, ensure_ascii=False, indent=2), mimetype="application/json")


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def catch_all(path):
    key = path.strip("/")
    if key in DECOYS:
        ctype, fn = DECOYS[key]
        return Response(fn(), mimetype=ctype)
    return Response(
        "<!DOCTYPE html><html><head><title>404 Not Found</title></head>"
        "<body><h1>Not Found</h1><p>The requested URL was not found on this server.</p>"
        "<hr><address>Apache/2.4.41 (Ubuntu) Server at localhost Port 80</address></body></html>",
        status=404,
        mimetype="text/html",
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 7860)))
