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


@app.route("/wp-admin/")
def wp_admin():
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
"""


@app.route("/.env")
def fake_env():
    return Response(FAKE_ENV, mimetype="text/plain")


@app.route("/phpmyadmin/", defaults={"sub": ""})
@app.route("/phpmyadmin/<path:sub>")
def fake_pma(sub):
    return Response(
        "<html><body><h2>phpMyAdmin</h2><form method=post>\n"
        "\u7528\u6237\u540d <input name=user><br>\u5bc6\u7801 <input name=pass type=password><br>"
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
        "SELECT path,COUNT(*) n FROM hits GROUP BY path ORDER BY n DESC LIMIT 10"
    ).fetchall()
    c.close()

    esc = html_mod.escape
    buf = [
        "<!DOCTYPE html><html><head><meta charset=utf-8>",
        "<meta http-equiv=refresh content=30>",
        "<title>Honeypot Log</title>",
        "<style>body{font-family:ui-monospace,Menlo,monospace;background:#111;color:#ddd;padding:16px}",
        "table{border-collapse:collapse;width:100%;font-size:12px}",
        "td,th{border-bottom:1px solid #333;padding:4px 6px;text-align:left;vertical-align:top}",
        "th{color:#7fd1ff} .ip{color:#ffd479} .p{color:#8fd18f}",
        "h1{font-size:16px;color:#7fd1ff} .k{color:#ff9f9f}",
        "</style></head><body>",
        "<h1>\U0001f36f Web Honeypot \u5b9e\u65f6\u65e5\u5fd7</h1>",
        f"<p>\u603b\u8bf7\u6c42 <b>{total}</b> \u00b7 \u72ec\u7acb IP <b>{uniq}</b> \u00b7 30 \u79d2\u81ea\u52a8\u5237\u65b0</p>",
        "<p>\u70ed\u95e8\u8def\u5f84\uff1a",
    ]
    for p, n in top:
        buf.append(f"<span class=p>{esc(p)}</span>({n}) ")
    buf.append("</p><table><tr><th>\u65f6\u95f4(UTC)</th><th>IP</th><th>\u65b9\u6cd5</th><th>\u8def\u5f84</th><th>UA</th><th>Body</th></tr>")
    for ts, ip, method, path, ua, body in rows:
        buf.append(
            "<tr><td>{}</td><td class=ip>{}</td><td>{}</td><td class=p>{}</td>"
            "<td>{}</td><td class=k>{}</td></tr>".format(
                esc(ts or ""), esc(ip or ""), esc(method or ""), esc(path or ""),
                esc((ua or "")[:120]), esc((body or "")[:160]),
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
    return Response(
        "<!DOCTYPE html><html><head><title>404 Not Found</title></head>"
        "<body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>",
        status=404,
        mimetype="text/html",
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 7860)))
