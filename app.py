# -*- coding: utf-8 -*-
import atexit
from datetime import datetime, timedelta
from functools import wraps
import hashlib
import hmac
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
import psutil
import requests
from flask import (
    Flask,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template_string,
    request,
    session,
    url_for,
)

APP_NAME = "STC BOT HOST"
PORT = int(os.environ.get("PORT", 10000))
SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "stc-super-secret-change-this-2026")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin12345")
USDT_BDT_RATE = float(os.environ.get("USDT_BDT_RATE", "120.0"))

BINANCE_API_KEY = os.environ.get("BINANCE_API_KEY", "")
BINANCE_SECRET_KEY = os.environ.get("BINANCE_SECRET_KEY", "")
BINANCE_PAY_ID = os.environ.get("BINANCE_PAY_ID", "1073988500")

OWNER_CONTACT = os.environ.get("OWNER_CONTACT", "https://t.me/ownerstcsakib")
UPDATE_CHANNEL = os.environ.get("UPDATE_CHANNEL", "https://t.me/stccommunitymain")

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_BOTS_DIR = os.path.join(BASE_DIR, "upload_bots")
DATA_DIR = os.path.join(BASE_DIR, "inf")
DATABASE_PATH = os.path.join(DATA_DIR, "web_host_render.db")

os.makedirs(UPLOAD_BOTS_DIR, exist_ok=True)
os.makedirs(DATA_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = SECRET_KEY

DB_LOCK = threading.Lock()
_DB_INITIALIZED = False
bot_scripts = {}

MALWARE_SIGNATURES = [b"MZ", b"\x7fELF", b"\xfe\xed\xfa", b"\xce\xfa\xed\xfe"]
SUSPICIOUS_EXTENSIONS = [
    ".exe", ".dll", ".bat", ".cmd", ".scr", ".com", ".msi", ".apk", ".jar", ".bin", ".iso"
]


def init_db():
    global _DB_INITIALIZED
    if _DB_INITIALIZED:
        return
    with DB_LOCK:
        if _DB_INITIALIZED:
            return
        conn = sqlite3.connect(DATABASE_PATH, timeout=15, check_same_thread=False)
        c = conn.cursor()
        c.execute("PRAGMA journal_mode=DELETE;")
        c.execute("CREATE TABLE IF NOT EXISTS users (user_id TEXT PRIMARY KEY, created_at TEXT)")
        c.execute(
            """CREATE TABLE IF NOT EXISTS plans (
                plan_id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                file_limit INTEGER NOT NULL,
                price TEXT NOT NULL,
                duration INTEGER NOT NULL,
                description TEXT DEFAULT ''
            )"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS subscriptions (
                user_id TEXT PRIMARY KEY,
                plan_name TEXT,
                file_limit INTEGER DEFAULT 5,
                expiry TEXT
            )"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS user_files (
                user_id TEXT,
                file_name TEXT,
                file_type TEXT,
                uploaded_at TEXT,
                PRIMARY KEY (user_id, file_name)
            )"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS pending_payments (
                user_id TEXT,
                plan_id INTEGER,
                paid_amount REAL,
                PRIMARY KEY (user_id, plan_id)
            )"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS used_txids (
                tx_id TEXT PRIMARY KEY,
                user_id TEXT,
                amount REAL,
                used_at TEXT
            )"""
        )
        c.execute("SELECT COUNT(*) FROM plans")
        if c.fetchone()[0] == 0:
            c.executemany(
                "INSERT INTO plans (name, file_limit, price, duration, description) VALUES (?, ?, ?, ?, ?)",
                [
                    ("Starter", 2, "200 BDT", 30, "Host up to 2 Python/JS bots"),
                    ("Pro", 5, "500 BDT", 30, "Host up to 5 bots + pip install"),
                    ("VIP Unlimited", 15, "10 USDT", 30, "Host up to 15 bots + priority support"),
                ],
            )
        conn.commit()
        conn.close()
        _DB_INITIALIZED = True


def get_db():
    init_db()
    conn = sqlite3.connect(DATABASE_PATH, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def get_current_user_id():
    uid = request.cookies.get("stc_uid") or session.get("stc_uid")
    if not uid or not re.match(r"^U[A-F0-9]{8}$", str(uid)):
        uid = "U" + uuid.uuid4().hex[:8].upper()
    session["stc_uid"] = uid
    try:
        with DB_LOCK:
            conn = get_db()
            conn.execute(
                "INSERT OR IGNORE INTO users (user_id, created_at) VALUES (?, ?)",
                (uid, datetime.now().isoformat()),
            )
            conn.commit()
            conn.close()
    except Exception:
        pass
    return uid


def attach_user_cookie(resp, uid):
    if request.cookies.get("stc_uid") != uid:
        is_secure = request.is_secure or request.headers.get("X-Forwarded-Proto") == "https"
        resp.set_cookie(
            "stc_uid",
            uid,
            max_age=60 * 60 * 24 * 365,
            httponly=True,
            secure=is_secure,
            samesite="Lax",
        )
    return resp


def parse_price_to_usdt(price_str):
    price_clean = str(price_str).upper().strip()
    numbers = re.findall(r"[-+]?\d*\.\d+|\d+", price_clean)
    if not numbers:
        return 0.0, price_str
    val = float(numbers[0])
    rate = USDT_BDT_RATE if USDT_BDT_RATE > 0 else 120.0
    if any(k in price_clean for k in ["BDT", "TAKA", "TK"]):
        usdt_val = round(val / rate, 2)
        return usdt_val, f"{price_str} (~{usdt_val} USDT)"
    return round(val, 2), f"{val} USDT"


def check_binance_payment(pay_order_id):
    if not BINANCE_API_KEY or not BINANCE_SECRET_KEY:
        return False, 0.0, "Binance API Key/Secret সেট করা নেই।"
    endpoint = "https://api.binance.com/sapi/v1/pay/transactions"
    timestamp = int(time.time() * 1000)
    query_string = f"timestamp={timestamp}"
    signature = hmac.new(
        BINANCE_SECRET_KEY.encode("utf-8"),
        query_string.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    try:
        res = requests.get(
            f"{endpoint}?{query_string}&signature={signature}",
            headers={"X-MBX-APIKEY": BINANCE_API_KEY},
            timeout=10,
        )
        if res.status_code == 200:
            data = res.json()
            txs = data.get("data", []) if isinstance(data, dict) else data
            for item in txs:
                oid = str(item.get("orderId", "") or item.get("transactionId", ""))
                if oid.strip() == str(pay_order_id).strip():
                    amt = float(item.get("amount", 0.0))
                    return True, amt, f"{amt} {item.get('currency', 'USDT')}"
            return False, 0.0, "Order ID পাওয়া যায়নি।"
        return False, 0.0, f"Binance API Error ({res.status_code})"
    except Exception as e:
        return False, 0.0, str(e)


def get_user_folder(user_id):
    folder = os.path.join(UPLOAD_BOTS_DIR, str(user_id))
    os.makedirs(folder, exist_ok=True)
    return folder


def get_user_subscription(user_id):
    try:
        conn = get_db()
        row = conn.execute("SELECT * FROM subscriptions WHERE user_id=?", (user_id,)).fetchone()
        conn.close()
        if not row:
            return None
        exp = datetime.fromisoformat(row["expiry"])
        if exp > datetime.now():
            return {
                "plan_name": row["plan_name"],
                "file_limit": row["file_limit"],
                "expiry": exp,
                "days_left": (exp - datetime.now()).days,
            }
    except Exception:
        pass
    return None


def is_bot_running(user_id, file_name):
    key = f"{user_id}_{file_name}"
    info = bot_scripts.get(key)
    if info and info.get("process"):
        try:
            proc = psutil.Process(info["process"].pid)
            if proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE:
                return True
        except Exception:
            pass
        bot_scripts.pop(key, None)
    return False


def stop_bot_process(user_id, file_name):
    key = f"{user_id}_{file_name}"
    info = bot_scripts.pop(key, None)
    if info:
        try:
            if info.get("log_file") and not info["log_file"].closed:
                info["log_file"].close()
        except Exception:
            pass
        try:
            proc = info.get("process")
            if proc and proc.pid:
                parent = psutil.Process(proc.pid)
                for child in parent.children(recursive=True):
                    child.terminate()
                parent.terminate()
        except Exception:
            pass


def start_bot_process(user_id, file_name, file_type):
    if is_bot_running(user_id, file_name):
        return False, "Already running."
    script_path = os.path.join(get_user_folder(user_id), file_name)
    if not os.path.exists(script_path):
        return False, "File not found."
    if file_type == "js" and subprocess.run(["which", "node"], capture_output=True).returncode != 0:
        return False, "Node.js not available."
    log_path = os.path.join(get_user_folder(user_id), f"{os.path.splitext(file_name)[0]}.log")
    log_file = open(log_path, "w", encoding="utf-8", errors="ignore")
    cmd = ["node", script_path] if file_type == "js" else [sys.executable, script_path]
    try:
        proc = subprocess.Popen(cmd, cwd=get_user_folder(user_id), stdout=log_file, stderr=log_file)
        bot_scripts[f"{user_id}_{file_name}"] = {"process": proc, "log_file": log_file}
        return True, f"Started (PID: {proc.pid})"
    except Exception as e:
        log_file.close()
        return False, str(e)


def safe_filename(name):
    return re.sub(r"[^a-zA-Z0-9._-]", "_", os.path.basename(name))


def is_safe_upload(content, filename):
    lower = filename.lower()
    if any(lower.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
        return False, "Blocked extension."
    if any(content.startswith(sig) for sig in MALWARE_SIGNATURES):
        return False, "Binary signature blocked."
    return True, "OK"


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("is_admin"):
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)
    return wrapper


BASE_STYLE = """
<style>
  body { background:#0b1020; color:#e8eefc; font-family:system-ui,sans-serif; margin:0; }
  .nav { display:flex; justify-content:space-between; padding:14px 20px; background:#131b31; border-bottom:1px solid #263357; flex-wrap:wrap; gap:8px; }
  .nav a { color:#93a4c9; text-decoration:none; margin-right:10px; }
  .container { max-width:1050px; margin:24px auto; padding:0 16px; }
  .card { background:#131b31; border:1px solid #263357; border-radius:12px; padding:18px; margin-bottom:16px; }
  .btn { display:inline-block; padding:8px 14px; border-radius:8px; background:#4f8cff; color:#fff; text-decoration:none; border:0; cursor:pointer; }
  .btn-ok { background:#22c55e; } .btn-err { background:#ef4444; } .btn-warn { background:#f59e0b; color:#111; }
  input { width:100%; padding:10px; border-radius:8px; border:1px solid #263357; background:#0d1428; color:#fff; margin:6px 0 12px; }
  table { width:100%; border-collapse:collapse; } th,td { padding:8px; border-bottom:1px solid #263357; text-align:left; }
  .flash { padding:10px 14px; border-radius:8px; background:#1e293b; margin-bottom:12px; }
</style>
"""

POPUP_HTML = """
<div id="tgModal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.75);align-items:center;justify-content:center;z-index:999;">
  <div style="background:#131b31;border:1px solid #263357;border-radius:14px;padding:22px;max-width:380px;text-align:center;">
    <h3>Join Telegram Channel</h3>
    <p style="color:#93a4c9;">আপডেট ও সাপোর্টের জন্য আমাদের চ্যানেলে জয়েন করুন।</p>
    <a class="btn btn-ok" href="{{ UPDATE_CHANNEL }}" target="_blank" onclick="closeTg()">Join Channel</a>
    <button class="btn btn-warn" type="button" onclick="closeTg()">Continue</button>
  </div>
</div>
<script>
(function(){
  var k="stc_tg_seen_v1";
  window.closeTg=function(){ try{localStorage.setItem(k,"1");}catch(e){} var m=document.getElementById("tgModal"); if(m)m.style.display="none"; };
  try{ if(!localStorage.getItem(k)){ document.getElementById("tgModal").style.display="flex"; } }catch(e){}
})();
</script>
"""


def render_page(body, uid=None, title=APP_NAME):
    uid_txt = f"ID: {uid}" if uid else ""
    tpl = (
        "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{title}</title>{BASE_STYLE}</head><body>"
        f"<div class='nav'><b>STC BOT HOST</b><div><a href='{url_for('dashboard')}'>Dashboard</a>"
        f"<a href='{url_for('plans_page')}'>Plans</a><a href='{url_for('admin_panel')}'>Admin</a><span>{uid_txt}</span></div></div>"
        "<div class='container'>{% for cat,msg in get_flashed_messages(with_categories=true) %}<div class='flash'>{{ msg }}</div>{% endfor %}"
        f"{body}</div>{POPUP_HTML}</body></html>"
    )
    resp = make_response(render_template_string(tpl, UPDATE_CHANNEL=UPDATE_CHANNEL))
    if uid:
        attach_user_cookie(resp, uid)
    return resp


@app.route("/health")
def health():
    return jsonify({"status": "ok", "service": APP_NAME}), 200


@app.route("/")
@app.route("/dashboard")
def dashboard():
    uid = get_current_user_id()
    sub = get_user_subscription(uid)
    files = []
    try:
        conn = get_db()
        files = conn.execute(
            "SELECT file_name, file_type FROM user_files WHERE user_id=? ORDER BY uploaded_at DESC",
            (uid,),
        ).fetchall()
        conn.close()
    except Exception:
        pass

    rows = ""
    for f in files:
        fn, ft = f["file_name"], f["file_type"]
        if ft == "txt":
            act = f"<a class='btn btn-warn' href='{url_for('install_req', file_name=fn)}'>Install pip</a> <a class='btn btn-err' href='{url_for('delete_file', file_name=fn)}'>Delete</a>"
            st = "Config"
        else:
            run = is_bot_running(uid, fn)
            st = "Running" if run else "Stopped"
            btn = f"<a class='btn btn-err' href='{url_for('stop_file', file_name=fn)}'>Stop</a>" if run else f"<a class='btn btn-ok' href='{url_for('start_file', file_name=fn)}'>Start</a>"
            act = f"{btn} <a class='btn' href='{url_for('view_logs', file_name=fn)}'>Logs</a> <a class='btn btn-err' href='{url_for('delete_file', file_name=fn)}'>Delete</a>"
        rows += f"<tr><td>{fn}</td><td>{ft}</td><td>{st}</td><td>{act}</td></tr>"

    plan_txt = f"{sub['plan_name']} ({sub['days_left']}d)" if sub else "No Active Plan"
    body = (
        f"<div class='card'><b>Your ID:</b> {uid} | <b>Plan:</b> {plan_txt} | "
        f"<a href='{OWNER_CONTACT}' target='_blank'>Owner</a> | <a href='{UPDATE_CHANNEL}' target='_blank'>Channel</a></div>"
        f"<div class='card'><h3>Upload (.py / .js / requirements.txt)</h3>"
        f"<form method='POST' action='{url_for('upload_file')}' enctype='multipart/form-data'>"
        f"<input type='file' name='file' accept='.py,.js,.txt' required><button class='btn btn-ok' type='submit'>Upload</button></form></div>"
        f"<div class='card'><h3>Files</h3><table><tr><th>Name</th><th>Type</th><th>Status</th><th>Action</th></tr>{rows or '<tr><td colspan=4>No files</td></tr>'}</table></div>"
    )
    return render_page(body, uid=uid)


@app.route("/plans")
def plans_page():
    uid = get_current_user_id()
    conn = get_db()
    plans = conn.execute("SELECT * FROM plans").fetchall()
    conn.close()
    cards = ""
    for p in plans:
        usdt, _ = parse_price_to_usdt(p["price"])
        cards += f"<div class='card'><h3>{p['name']}</h3><p>{p['price']} (~{usdt} USDT) • {p['duration']}d • Limit {p['file_limit']}</p><a class='btn btn-ok' href='{url_for('buy_plan', plan_id=p['plan_id'])}'>Buy</a></div>"
    return render_page(cards or "<div class='card'>No plans</div>", uid=uid, title="Plans")


@app.route("/buy/<int:plan_id>", methods=["GET", "POST"])
def buy_plan(plan_id):
    uid = get_current_user_id()
    conn = get_db()
    plan = conn.execute("SELECT * FROM plans WHERE plan_id=?", (plan_id,)).fetchone()
    if not plan:
        conn.close()
        return redirect(url_for("plans_page"))
    usdt_price, fmt_price = parse_price_to_usdt(plan["price"])
    if request.method == "POST":
        tx_id = request.form.get("tx_id", "").strip()
        if tx_id:
            used = conn.execute("SELECT tx_id FROM used_txids WHERE tx_id=?", (tx_id,)).fetchone()
            if used:
                flash("TxID already used.")
            else:
                ok, amt, info = check_binance_payment(tx_id)
                if ok and amt >= usdt_price:
                    with DB_LOCK:
                        conn.execute("INSERT INTO used_txids VALUES (?,?,?,?)", (tx_id, uid, amt, datetime.now().isoformat()))
                        exp = (datetime.now() + timedelta(days=int(plan["duration"]))).isoformat()
                        conn.execute("INSERT OR REPLACE INTO subscriptions VALUES (?,?,?,?)", (uid, plan["name"], int(plan["file_limit"]), exp))
                        conn.commit()
                    conn.close()
                    flash("Package activated!")
                    return redirect(url_for("dashboard"))
                flash(f"Verify failed: {info}")
    conn.close()
    body = (
        f"<div class='card'><h3>{plan['name']} - {fmt_price}</h3><p>Pay ID: <b>{BINANCE_PAY_ID}</b></p>"
        f"<form method='POST'><input type='text' name='tx_id' placeholder='Binance Order ID' required>"
        f"<button class='btn btn-ok' type='submit'>Verify</button></form></div>"
    )
    return render_page(body, uid=uid, title="Buy")


@app.route("/upload", methods=["POST"])
def upload_file():
    uid = get_current_user_id()
    sub = get_user_subscription(uid)
    if not sub:
        flash("Buy a plan first.")
        return redirect(url_for("plans_page"))
    f = request.files.get("file")
    if not f or not f.filename:
        return redirect(url_for("dashboard"))
    fname = safe_filename(f.filename)
    ext = os.path.splitext(fname)[1].lower()
    if ext not in [".py", ".js", ".txt"]:
        flash("Invalid file type.")
        return redirect(url_for("dashboard"))
    content = f.read()
    ok, reason = is_safe_upload(content, fname)
    if not ok:
        flash(reason)
        return redirect(url_for("dashboard"))
    with DB_LOCK:
        conn = get_db()
        cnt = conn.execute("SELECT COUNT(*) FROM user_files WHERE user_id=?", (uid,)).fetchone()[0]
        if cnt >= sub["file_limit"]:
            conn.close()
            flash("File limit reached.")
            return redirect(url_for("dashboard"))
        with open(os.path.join(get_user_folder(uid), fname), "wb") as out:
            out.write(content)
        ftype = "py" if ext == ".py" else ("js" if ext == ".js" else "txt")
        conn.execute("INSERT OR REPLACE INTO user_files VALUES (?,?,?,?)", (uid, fname, ftype, datetime.now().isoformat()))
        conn.commit()
        conn.close()
    flash("Uploaded.")
    return redirect(url_for("dashboard"))


@app.route("/start/<path:file_name>")
def start_file(file_name):
    uid = get_current_user_id()
    fname = safe_filename(file_name)
    ftype = "js" if fname.endswith(".js") else "py"
    ok, msg = start_bot_process(uid, fname, ftype)
    flash(msg)
    return redirect(url_for("dashboard"))


@app.route("/stop/<path:file_name>")
def stop_file(file_name):
    stop_bot_process(get_current_user_id(), safe_filename(file_name))
    flash("Stopped.")
    return redirect(url_for("dashboard"))


@app.route("/install/<path:file_name>")
def install_req(file_name):
    uid = get_current_user_id()
    req_path = os.path.join(get_user_folder(uid), safe_filename(file_name))
    if os.path.exists(req_path):
        res = subprocess.run([sys.executable, "-m", "pip", "install", "-r", req_path], capture_output=True, text=True, timeout=120)
        flash("Installed." if res.returncode == 0 else res.stderr[:200])
    return redirect(url_for("dashboard"))


@app.route("/logs/<path:file_name>")
def view_logs(file_name):
    uid = get_current_user_id()
    fname = safe_filename(file_name)
    p = os.path.join(get_user_folder(uid), f"{os.path.splitext(fname)[0]}.log")
    txt = open(p, "r", encoding="utf-8", errors="ignore").read()[-4000:] if os.path.exists(p) else "No logs."
    return render_page(f"<div class='card'><pre>{txt}</pre></div>", uid=uid, title="Logs")


@app.route("/delete/<path:file_name>")
def delete_file(file_name):
    uid = get_current_user_id()
    fname = safe_filename(file_name)
    stop_bot_process(uid, fname)
    p = os.path.join(get_user_folder(uid), fname)
    if os.path.exists(p):
        os.remove(p)
    with DB_LOCK:
        conn = get_db()
        conn.execute("DELETE FROM user_files WHERE user_id=? AND file_name=?", (uid, fname))
        conn.commit()
        conn.close()
    return redirect(url_for("dashboard"))


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        if request.form.get("password") == ADMIN_PASSWORD:
            session["is_admin"] = True
            return redirect(url_for("admin_panel"))
        flash("Wrong password.")
    return render_page("<div class='card'><form method='POST'><input type='password' name='password' required><button class='btn' type='submit'>Login</button></form></div>", title="Admin Login")


@app.route("/admin/logout")
def admin_logout():
    session.pop("is_admin", None)
    return redirect(url_for("dashboard"))


@app.route("/admin")
@admin_required
def admin_panel():
    conn = get_db()
    users = conn.execute("SELECT user_id FROM users").fetchall()
    plans = conn.execute("SELECT * FROM plans").fetchall()
    conn.close()
    p_rows = "".join(f"<tr><td>{p['plan_id']}</td><td>{p['name']}</td><td>{p['price']}</td><td><a href='{url_for('admin_delete_plan', plan_id=p['plan_id'])}'>Del</a></td></tr>" for p in plans)
    u_rows = "".join(f"<tr><td>{u['user_id']}</td><td><a href='{url_for('admin_remove_sub', user_id=u['user_id'])}'>Remove Sub</a></td></tr>" for u in users)
    body = (
        f"<div class='card'><h3>Add Plan</h3><form method='POST' action='{url_for('admin_add_plan')}'>"
        f"<input name='name' placeholder='Name' required><input name='file_limit' type='number' value='5' required>"
        f"<input name='price' placeholder='500 BDT' required><input name='duration' type='number' value='30' required>"
        f"<button class='btn btn-ok' type='submit'>Add</button></form></div>"
        f"<div class='card'><h3>Plans</h3><table>{p_rows}</table></div>"
        f"<div class='card'><h3>Users</h3><table>{u_rows}</table></div>"
    )
    return render_page(body, title="Admin")


@app.route("/admin/add_plan", methods=["POST"])
@admin_required
def admin_add_plan():
    with DB_LOCK:
        conn = get_db()
        conn.execute(
            "INSERT INTO plans (name, file_limit, price, duration, description) VALUES (?,?,?,?,?)",
            (request.form["name"], int(request.form["file_limit"]), request.form["price"], int(request.form["duration"]), ""),
        )
        conn.commit()
        conn.close()
    return redirect(url_for("admin_panel"))


@app.route("/admin/delete_plan/<int:plan_id>")
@admin_required
def admin_delete_plan(plan_id):
    with DB_LOCK:
        conn = get_db()
        conn.execute("DELETE FROM plans WHERE plan_id=?", (plan_id,))
        conn.commit()
        conn.close()
    return redirect(url_for("admin_panel"))


@app.route("/admin/remove_sub/<string:user_id>")
@admin_required
def admin_remove_sub(user_id):
    with DB_LOCK:
        conn = get_db()
        conn.execute("DELETE FROM subscriptions WHERE user_id=?", (user_id,))
        conn.commit()
        conn.close()
    return redirect(url_for("admin_panel"))


atexit.register(lambda: [stop_bot_process(*k.split("_", 1)) for k in list(bot_scripts.keys())])

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT, debug=False)
