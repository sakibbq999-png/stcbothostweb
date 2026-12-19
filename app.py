# -*- coding: utf-8 -*-
"""
STC Bot Host - Render + GitHub Ready Web Hosting Platform (Single File)
Fixes for Gunicorn + Render:
- Safe DB init under DB_LOCK (works with gunicorn workers)
- Health check endpoint (/health)
- No-login browser User ID (cookie + session)
- Admin panel login (/admin/login) with ADMIN_PASSWORD
- Binance Pay auto verification (partial payment + duplicate TxID protection)
- Upload .py, .js, requirements.txt + Start/Stop/Logs/Delete
"""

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

# ======================== CONFIGURATION ========================
APP_NAME = "STC BOT HOST"
PORT = int(os.environ.get("PORT", 8080))
SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "stc-super-secret-change-this-2026")

# Admin Panel Password (Access via /admin)
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin12345")

# Currency Conversion Rate
USDT_BDT_RATE = float(os.environ.get("USDT_BDT_RATE", "120.0"))

# Binance Pay Integration Config
BINANCE_API_KEY = os.environ.get("BINANCE_API_KEY", "")
BINANCE_SECRET_KEY = os.environ.get("BINANCE_SECRET_KEY", "")
BINANCE_PAY_ID = os.environ.get("BINANCE_PAY_ID", "1073988500")

# Support / Branding Links
OWNER_CONTACT = os.environ.get("OWNER_CONTACT", "https://t.me/ownerstcsakib")
UPDATE_CHANNEL = os.environ.get("UPDATE_CHANNEL", "https://t.me/stccommunitymain")

# Directories & Database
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
bot_scripts = {}  # key: f"{user_id}_{file_name}" -> {process, log_file, start_time, ...}

# Malware / Security Signatures
MALWARE_SIGNATURES = [b"MZ", b"\x7fELF", b"\xfe\xed\xfa", b"\xce\xfa\xed\xfe"]
SUSPICIOUS_EXTENSIONS = [
    ".exe", ".dll", ".bat", ".cmd", ".scr", ".com", ".msi", ".apk", ".jar", ".bin", ".iso"
]


# ======================== DATABASE SETUP ========================
def init_db():
    global _DB_INITIALIZED
    if _DB_INITIALIZED:
        return
    with DB_LOCK:
        if _DB_INITIALIZED:
            return
        conn = sqlite3.connect(DATABASE_PATH, timeout=30, check_same_thread=False)
        c = conn.cursor()
        c.execute("PRAGMA journal_mode=WAL;")
        c.execute(
            """CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                created_at TEXT
            )"""
        )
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
            default_plans = [
                ("Starter", 2, "200 BDT", 30, "Host up to 2 Python/JS bots with 24/7 uptime"),
                ("Pro", 5, "500 BDT", 30, "Host up to 5 bots + auto requirements.txt install"),
                ("VIP Unlimited", 15, "10 USDT", 30, "Host up to 15 bots + priority support"),
            ]
            c.executemany(
                "INSERT INTO plans (name, file_limit, price, duration, description) VALUES (?, ?, ?, ?, ?)",
                default_plans,
            )

        conn.commit()
        conn.close()
        _DB_INITIALIZED = True


def get_db():
    init_db()
    conn = sqlite3.connect(DATABASE_PATH, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


# ======================== USER ID (NO LOGIN) ========================
def get_current_user_id():
    uid = request.cookies.get("stc_uid") or session.get("stc_uid")
    if not uid or not re.match(r"^U[A-F0-9]{8}$", str(uid)):
        uid = "U" + uuid.uuid4().hex[:8].upper()
    session["stc_uid"] = uid

    with DB_LOCK:
        conn = get_db()
        conn.execute(
            "INSERT OR IGNORE INTO users (user_id, created_at) VALUES (?, ?)",
            (uid, datetime.now().isoformat()),
        )
        conn.commit()
        conn.close()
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


# ======================== HELPERS ========================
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
        return False, 0.0, "Binance API Key/Secret Environment Variable এ সেট করা নেই।"

    endpoint = "https://api.binance.com/sapi/v1/pay/transactions"
    timestamp = int(time.time() * 1000)
    query_string = f"timestamp={timestamp}"
    signature = hmac.new(
        BINANCE_SECRET_KEY.encode("utf-8"),
        query_string.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    url = f"{endpoint}?{query_string}&signature={signature}"
    headers = {"X-MBX-APIKEY": BINANCE_API_KEY}

    try:
        res = requests.get(url, headers=headers, timeout=12)
        if res.status_code == 200:
            data = res.json()
            transactions = data.get("data", []) if isinstance(data, dict) else data
            for item in transactions:
                order_id_str = str(item.get("orderId", "") or item.get("transactionId", ""))
                if order_id_str.strip() == str(pay_order_id).strip():
                    amount = float(item.get("amount", 0.0))
                    currency = item.get("currency", "USDT")
                    return True, amount, f"{amount} {currency}"
            return False, 0.0, "এই Order/Transaction ID টি Binance Pay হিস্টোরিতে পাওয়া যায়নি।"
        return False, 0.0, f"Binance API Error ({res.status_code})।"
    except Exception as e:
        return False, 0.0, f"Connection Error: {str(e)}"


def get_user_folder(user_id):
    folder = os.path.join(UPLOAD_BOTS_DIR, str(user_id))
    os.makedirs(folder, exist_ok=True)
    return folder


def get_user_subscription(user_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM subscriptions WHERE user_id=?", (user_id,)).fetchone()
    conn.close()
    if not row:
        return None
    try:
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
        except psutil.NoSuchProcess:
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
        return False, "Script is already running."
    user_folder = get_user_folder(user_id)
    script_path = os.path.join(user_folder, file_name)
    if not os.path.exists(script_path):
        return False, "File not found."

    if file_type == "js":
        node_check = subprocess.run(["which", "node"], capture_output=True, text=True)
        if node_check.returncode != 0:
            return False, "Node.js is not installed on this Render container."

    log_path = os.path.join(user_folder, f"{os.path.splitext(file_name)[0]}.log")
    log_file = open(log_path, "w", encoding="utf-8", errors="ignore")

    cmd = ["node", script_path] if file_type == "js" else [sys.executable, script_path]
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=user_folder,
            stdout=log_file,
            stderr=log_file,
            stdin=subprocess.PIPE,
        )
        key = f"{user_id}_{file_name}"
        bot_scripts[key] = {
            "process": proc,
            "log_file": log_file,
            "start_time": datetime.now(),
            "file_type": file_type,
        }
        return True, f"Started successfully (PID: {proc.pid})"
    except Exception as e:
        log_file.close()
        return False, f"Failed to start: {str(e)}"


def safe_filename(name):
    name = os.path.basename(name)
    return re.sub(r"[^a-zA-Z0-9._-]", "_", name)


def is_safe_upload(content, filename):
    lower = filename.lower()
    if any(lower.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
        return False, "Suspicious executable file extension blocked."
    for sig in MALWARE_SIGNATURES:
        if content.startswith(sig):
            return False, "Binary/executable signature detected."
    return True, "OK"


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("is_admin"):
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)
    return wrapper


# ======================== HTML TEMPLATES ========================
BASE_STYLE = """
<style>
  :root {
    --bg: #0b1020; --card: #131b31; --card2: #18223d; --border: #263357;
    --text: #e8eefc; --muted: #93a4c9; --primary: #4f8cff;
    --success: #22c55e; --danger: #ef4444; --warning: #f59e0b;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: 'Segoe UI', system-ui, sans-serif; }
  body { background: var(--bg); color: var(--text); min-height: 100vh; }
  a { color: var(--primary); text-decoration: none; }
  .nav {
    display: flex; justify-content: space-between; align-items: center;
    padding: 14px 24px; background: var(--card); border-bottom: 1px solid var(--border);
    flex-wrap: wrap; gap: 10px;
  }
  .brand { font-size: 1.25rem; font-weight: 700; color: #fff; }
  .brand span { color: var(--primary); }
  .nav-links { display: flex; gap: 14px; align-items: center; flex-wrap: wrap; }
  .nav-links a { color: var(--muted); font-size: .95rem; padding: 6px 10px; border-radius: 8px; }
  .nav-links a:hover { color: #fff; background: var(--card2); }
  .container { max-width: 1120px; margin: 28px auto; padding: 0 18px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 18px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 20px; margin-bottom: 18px; }
  .card h2, .card h3 { margin-bottom: 12px; }
  .stat-val { font-size: 1.7rem; font-weight: 700; color: #fff; margin-top: 6px; }
  .muted { color: var(--muted); font-size: .9rem; }
  .btn {
    display: inline-block; padding: 9px 16px; border-radius: 8px; border: none;
    cursor: pointer; font-weight: 600; font-size: .9rem; color: #fff; background: var(--primary);
  }
  .btn:hover { opacity: .9; }
  .btn-success { background: var(--success); }
  .btn-danger { background: var(--danger); }
  .btn-warning { background: var(--warning); color: #111; }
  .btn-sm { padding: 6px 11px; font-size: .82rem; }
  input {
    width: 100%; padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border);
    background: #0d1428; color: var(--text); margin-top: 6px; margin-bottom: 14px;
  }
  label { font-size: .88rem; color: var(--muted); }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); font-size: .9rem; }
  th { color: var(--muted); font-weight: 600; }
  .badge { padding: 4px 9px; border-radius: 99px; font-size: .78rem; font-weight: 600; }
  .badge-ok { background: rgba(34,197,94,.2); color: #4ade80; }
  .badge-err { background: rgba(239,68,68,.2); color: #f87171; }
  .badge-warn { background: rgba(245,158,11,.2); color: #fbbf24; }
  .flash { padding: 12px 16px; border-radius: 10px; margin-bottom: 16px; font-size: .92rem; }
  .flash-success { background: rgba(34,197,94,.18); border: 1px solid #22c55e; color: #bbf7d0; }
  .flash-danger { background: rgba(239,68,68,.18); border: 1px solid #ef4444; color: #fecaca; }
  .flash-warning { background: rgba(245,158,11,.18); border: 1px solid #f59e0b; color: #fde68a; }
  pre { background: #070b16; border: 1px solid var(--border); border-radius: 10px; padding: 14px; overflow-x: auto; font-size: .84rem; color: #cbd5e1; max-height: 460px; }
  .auth-box { max-width: 460px; margin: 36px auto; }

  .tg-modal-backdrop {
    position: fixed; inset: 0; background: rgba(3, 7, 18, 0.78);
    display: none; align-items: center; justify-content: center; z-index: 9999; padding: 16px;
  }
  .tg-modal-backdrop.show { display: flex; }
  .tg-modal {
    background: var(--card); border: 1px solid var(--border); border-radius: 16px;
    max-width: 420px; width: 100%; padding: 24px; text-align: center;
    box-shadow: 0 20px 50px rgba(0,0,0,0.55);
  }
  .tg-modal h3 { font-size: 1.25rem; margin-bottom: 10px; color: #fff; }
  .tg-modal p { color: var(--muted); font-size: .92rem; line-height: 1.55; margin-bottom: 18px; }
  .tg-modal-actions { display: flex; flex-direction: column; gap: 10px; }
</style>
"""


def render_page(body_html, uid=None, title=APP_NAME):
    uid_badge = f'<span class="badge badge-warn">ID: {uid}</span>' if uid else ""
    nav_links = f"""
      <a href="{url_for('dashboard')}">Dashboard</a>
      <a href="{url_for('plans_page')}">Plans</a>
      <a href="{url_for('admin_panel')}">Admin</a>
      {uid_badge}
    """
    template = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{title}</title>
  {BASE_STYLE}
</head>
<body>
  <div class="nav">
    <a href="{url_for('dashboard')}" class="brand">🚀 <span>STC</span> BOT HOST</a>
    <div class="nav-links">{nav_links}</div>
  </div>
  <div class="container">
    {{% with messages = get_flashed_messages(with_categories=true) %}}
      {{% if messages %}}
        {{% for category, msg in messages %}}
          <div class="flash flash-{{{{ category }}}}">{{{{ msg }}}}</div>
        {{% endfor %}}
      {{% endif %}}
    {{% endwith %}}
    {body_html}
  </div>

  <div id="tgJoinModal" class="tg-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="tgModalTitle">
    <div class="tg-modal">
      <h3 id="tgModalTitle">📢 Join Our Telegram Channel</h3>
      <p>নতুন আপডেট, সাপোর্ট এবং অফার পেতে আমাদের অফিশিয়াল Telegram চ্যানেলে জয়েন করুন।</p>
      <div class="tg-modal-actions">
        <a href="{UPDATE_CHANNEL}" target="_blank" rel="noopener noreferrer" class="btn btn-success" onclick="dismissTgModal()">Join Telegram Channel</a>
        <button type="button" class="btn btn-warning" onclick="dismissTgModal()">Continue to Website</button>
      </div>
    </div>
  </div>
  <script>
    (function() {
      var key = "stc_tg_popup_seen_v1";
      function showModal() {
        var el = document.getElementById("tgJoinModal");
        if (el) el.classList.add("show");
      }
      window.dismissTgModal = function() {
        try { localStorage.setItem(key, "1"); } catch (e) {}
        var el = document.getElementById("tgJoinModal");
        if (el) el.classList.remove("show");
      };
      try {
        if (!localStorage.getItem(key)) {
          window.addEventListener("DOMContentLoaded", showModal);
        }
      } catch (e) {
        window.addEventListener("DOMContentLoaded", showModal);
      }
    })();
  </script>

</body>
</html>"""
    html = render_template_string(template, UPDATE_CHANNEL=UPDATE_CHANNEL)
    resp = make_response(html)
    if uid:
        attach_user_cookie(resp, uid)
    return resp


# ======================== HEALTH CHECK ========================
@app.route("/health")
def health():
    return jsonify({"status": "ok", "service": APP_NAME}), 200


# ======================== USER ROUTES (NO LOGIN) ========================
@app.route("/")
@app.route("/dashboard")
def dashboard():
    uid = get_current_user_id()
    sub = get_user_subscription(uid)

    conn = get_db()
    files = conn.execute(
        "SELECT file_name, file_type, uploaded_at FROM user_files WHERE user_id=? ORDER BY uploaded_at DESC",
        (uid,),
    ).fetchall()
    conn.close()

    file_limit = sub["file_limit"] if sub else 0
    plan_label = f"{sub['plan_name']} ({sub['days_left']}d left)" if sub else "No Active Plan"

    rows = ""
    for f in files:
        fn, ft = f["file_name"], f["file_type"]
        if ft == "txt":
            status = '<span class="badge badge-warn">Config</span>'
            actions = f"""
            <a href="{url_for('install_req', file_name=fn)}" class="btn btn-warning btn-sm">Install pip</a>
            <a href="{url_for('delete_file', file_name=fn)}" class="btn btn-danger btn-sm">Delete</a>"""
        else:
            running = is_bot_running(uid, fn)
            status = '<span class="badge badge-ok">Running</span>' if running else '<span class="badge badge-err">Stopped</span>'
            toggle_btn = (
                f'<a href="{url_for("stop_file", file_name=fn)}" class="btn btn-danger btn-sm">Stop</a>'
                if running
                else f'<a href="{url_for("start_file", file_name=fn)}" class="btn btn-success btn-sm">Start</a>'
            )
            actions = f"""
            {toggle_btn}
            <a href="{url_for('view_logs', file_name=fn)}" class="btn btn-sm">Logs</a>
            <a href="{url_for('delete_file', file_name=fn)}" class="btn btn-danger btn-sm">Delete</a>"""
        rows += f"<tr><td><b>{fn}</b></td><td>{ft.upper()}</td><td>{status}</td><td>{actions}</td></tr>"

    body = f"""
    <div class="grid">
      <div class="card">
        <div class="muted">Your Auto ID (No Login Needed)</div>
        <div class="stat-val" style="font-size:1.4rem; color:#fbbf24;">{uid}</div>
        <p class="muted" style="margin-top:4px;">এই আইডিটি আপনার ব্রাউজারে সেভ থাকে।</p>
      </div>
      <div class="card">
        <div class="muted">Active Plan</div>
        <div class="stat-val" style="font-size:1.3rem;">{plan_label}</div>
        {'' if sub else f'<a href="{url_for("plans_page")}" class="btn btn-sm" style="margin-top:8px;">Buy a Plan</a>'}
      </div>
      <div class="card">
        <div class="muted">Hosted Files</div>
        <div class="stat-val">{len(files)} / {file_limit}</div>
      </div>
      <div class="card">
        <div class="muted">Support</div>
        <div style="margin-top:12px;">
          <a href="{OWNER_CONTACT}" target="_blank" class="btn btn-sm">Owner</a>
          <a href="{UPDATE_CHANNEL}" target="_blank" class="btn btn-warning btn-sm">Channel</a>
        </div>
      </div>
    </div>

    <div class="card">
      <h3>🚀 Upload Bot File (.py / .js / requirements.txt)</h3>
      <form method="POST" action="{url_for('upload_file')}" enctype="multipart/form-data">
        <input type="file" name="file" accept=".py,.js,.txt" required>
        <button type="submit" class="btn btn-success">Upload File</button>
      </form>
      <p class="muted" style="margin-top:6px;">Tip: <code>requirements.txt</code> আপলোড করে সরাসরি <b>Install pip</b> বাটনে ক্লিক করে প্যাকেজ ইনস্টল করতে পারবেন।</p>
    </div>

    <div class="card">
      <h3>📁 Your Hosted Files</h3>
      <table>
        <thead><tr><th>File Name</th><th>Type</th><th>Status</th><th>Actions</th></tr></thead>
        <tbody>{rows or '<tr><td colspan="4" class="muted">No files uploaded yet.</td></tr>'}</tbody>
      </table>
    </div>"""
    return render_page(body, uid=uid, title=f"{APP_NAME} - Dashboard")


@app.route("/plans")
def plans_page():
    uid = get_current_user_id()
    conn = get_db()
    plans = conn.execute("SELECT * FROM plans").fetchall()
    conn.close()
    cards = ""
    for p in plans:
        usdt, fmt = parse_price_to_usdt(p["price"])
        cards += f"""
        <div class="card">
          <h3>📦 {p['name']}</h3>
          <div class="stat-val">{p['price']}</div>
          <p class="muted" style="margin:6px 0 12px;">Binance Pay: <b>{usdt} USDT</b> • {p['duration']} Days</p>
          <p class="muted" style="margin-bottom:14px;">📁 File Limit: <b>{p['file_limit']}</b><br>{p['description'] or ''}</p>
          <a href="{url_for('buy_plan', plan_id=p['plan_id'])}" class="btn btn-success">Buy Now (Auto Verify)</a>
        </div>"""
    return render_page(
        f"<h2 style='margin-bottom:16px;'>💳 Hosting Plans</h2><div class='grid'>{cards or '<p class=muted>No plans yet.</p>'}</div>",
        uid=uid,
        title="Plans",
    )


@app.route("/buy/<int:plan_id>", methods=["GET", "POST"])
def buy_plan(plan_id):
    uid = get_current_user_id()
    conn = get_db()
    plan = conn.execute("SELECT * FROM plans WHERE plan_id=?", (plan_id,)).fetchone()
    if not plan:
        conn.close()
        flash("Plan not found.", "danger")
        return redirect(url_for("plans_page"))

    usdt_price, formatted_price = parse_price_to_usdt(plan["price"])
    pending = conn.execute(
        "SELECT paid_amount FROM pending_payments WHERE user_id=? AND plan_id=?",
        (uid, plan_id),
    ).fetchone()
    already_paid = float(pending["paid_amount"]) if pending else 0.0
    due_amount = max(0.0, round(usdt_price - already_paid, 2))

    if request.method == "POST":
        tx_id = request.form.get("tx_id", "").strip()
        if not tx_id:
            flash("Please enter your Binance Pay Order / Transaction ID.", "warning")
        else:
            used = conn.execute("SELECT tx_id FROM used_txids WHERE tx_id=?", (tx_id,)).fetchone()
            if used:
                flash("এই Order/Transaction ID ইতিপূর্বেই ব্যবহার করা হয়েছে!", "danger")
            else:
                is_valid, paid_new, msg_or_amt = check_binance_payment(tx_id)
                if is_valid:
                    with DB_LOCK:
                        conn.execute(
                            "INSERT INTO used_txids (tx_id, user_id, amount, used_at) VALUES (?, ?, ?, ?)",
                            (tx_id, uid, paid_new, datetime.now().isoformat()),
                        )
                        total_paid = round(already_paid + paid_new, 2)
                        if total_paid < usdt_price:
                            rem = round(usdt_price - total_paid, 2)
                            conn.execute(
                                "INSERT OR REPLACE INTO pending_payments (user_id, plan_id, paid_amount) VALUES (?, ?, ?)",
                                (uid, plan_id, total_paid),
                            )
                            conn.commit()
                            flash(f"Partial Payment Received ({paid_new} USDT). বাকি {rem} USDT পাঠিয়ে নতুন TxID দিন।", "warning")
                            already_paid = total_paid
                            due_amount = rem
                        else:
                            conn.execute("DELETE FROM pending_payments WHERE user_id=? AND plan_id=?", (uid, plan_id))
                            expiry = datetime.now() + timedelta(days=int(plan["duration"]))
                            conn.execute(
                                "INSERT OR REPLACE INTO subscriptions (user_id, plan_name, file_limit, expiry) VALUES (?, ?, ?, ?)",
                                (uid, plan["name"], int(plan["file_limit"]), expiry.isoformat()),
                            )
                            conn.commit()
                            conn.close()
                            flash(f"🎉 পেমেন্ট ভেরিফাইড! আপনার '{plan['name']}' প্যাকেজটি {plan['duration']} দিনের জন্য একটিভ হয়েছে।", "success")
                            return redirect(url_for("dashboard"))
                else:
                    flash(f"ভেরিফিকেশন ব্যর্থ: {msg_or_amt}", "danger")

    conn.close()
    body = f"""
    <div class="card auth-box" style="max-width:540px;">
      <h2>💛 Binance Pay Auto Verification</h2>
      <p class="muted">Your ID: <b>{uid}</b> | Plan: <b>{plan['name']}</b> ({plan['duration']} Days)</p>
      <p style="margin:10px 0;">Total Price: <b>{formatted_price}</b></p>
      <p style="margin-bottom:14px;">Already Paid: <b>{already_paid} USDT</b> | Due: <b style="color:#fbbf24;">{due_amount} USDT</b></p>
      <div style="background:#0d1428; padding:14px; border-radius:10px; border:1px solid #263357; margin-bottom:16px;">
        <p class="muted">1. Binance App → Pay → Send এ যান</p>
        <p class="muted">2. ঠিক <b>{due_amount} USDT</b> নিচের Pay ID-তে পাঠান:</p>
        <p style="font-size:1.2rem; margin:8px 0; color:#4f8cff;"><b>Pay ID: {BINANCE_PAY_ID}</b></p>
        <p class="muted">3. প্রাপ্ত Order ID / Transaction ID নিচে সাবমিট করুন।</p>
      </div>
      <form method="POST">
        <label>Binance Order ID / Transaction ID</label>
        <input type="text" name="tx_id" required placeholder="e.g. P_A1B2C3D4E5">
        <button type="submit" class="btn btn-success" style="width:100%;">Verify & Activate Package</button>
      </form>
    </div>"""
    return render_page(body, uid=uid, title="Buy Plan")


@app.route("/upload", methods=["POST"])
def upload_file():
    uid = get_current_user_id()
    sub = get_user_subscription(uid)
    if not sub:
        flash("ফাইল আপলোড করতে প্রথমে একটি প্ল্যান কিনুন।", "danger")
        return redirect(url_for("plans_page"))

    f = request.files.get("file")
    if not f or not f.filename:
        flash("No file selected.", "warning")
        return redirect(url_for("dashboard"))

    fname = safe_filename(f.filename)
    ext = os.path.splitext(fname)[1].lower()
    if ext not in [".py", ".js", ".txt"]:
        flash("Only .py, .js, and requirements.txt files are allowed.", "danger")
        return redirect(url_for("dashboard"))

    content = f.read()
    ok, reason = is_safe_upload(content, fname)
    if not ok:
        flash(f"Security Alert: {reason}", "danger")
        return redirect(url_for("dashboard"))

    with DB_LOCK:
        conn = get_db()
        existing = conn.execute("SELECT file_name FROM user_files WHERE user_id=? AND file_name=?", (uid, fname)).fetchone()
        count = conn.execute("SELECT COUNT(*) FROM user_files WHERE user_id=?", (uid,)).fetchone()[0]
        if not existing and count >= sub["file_limit"]:
            conn.close()
            flash(f"File limit ({sub['file_limit']}) reached for your current plan.", "danger")
            return redirect(url_for("dashboard"))

        folder = get_user_folder(uid)
        with open(os.path.join(folder, fname), "wb") as out:
            out.write(content)

        ftype = "py" if ext == ".py" else ("js" if ext == ".js" else "txt")
        conn.execute(
            "INSERT OR REPLACE INTO user_files (user_id, file_name, file_type, uploaded_at) VALUES (?, ?, ?, ?)",
            (uid, fname, ftype, datetime.now().isoformat()),
        )
        conn.commit()
        conn.close()
    flash(f"Uploaded '{fname}' successfully!", "success")
    return redirect(url_for("dashboard"))


@app.route("/start/<path:file_name>")
def start_file(file_name):
    uid = get_current_user_id()
    fname = safe_filename(file_name)
    ext = os.path.splitext(fname)[1].lower()
    ftype = "js" if ext == ".js" else "py"
    ok, msg = start_bot_process(uid, fname, ftype)
    flash(msg, "success" if ok else "danger")
    return redirect(url_for("dashboard"))


@app.route("/stop/<path:file_name>")
def stop_file(file_name):
    fname = safe_filename(file_name)
    stop_bot_process(get_current_user_id(), fname)
    flash(f"Stopped '{fname}'.", "warning")
    return redirect(url_for("dashboard"))


@app.route("/install/<path:file_name>")
def install_req(file_name):
    uid = get_current_user_id()
    fname = safe_filename(file_name)
    req_path = os.path.join(get_user_folder(uid), fname)
    if not os.path.exists(req_path):
        flash("requirements.txt not found.", "danger")
        return redirect(url_for("dashboard"))
    try:
        res = subprocess.run(
            [sys.executable, "-m", "pip", "install", "-r", req_path],
            capture_output=True, text=True, timeout=120,
        )
        if res.returncode == 0:
            flash(f"Packages from '{fname}' installed successfully!", "success")
        else:
            flash(f"pip install error: {res.stderr[:250]}", "danger")
    except Exception as e:
        flash(f"Error: {str(e)}", "danger")
    return redirect(url_for("dashboard"))


@app.route("/logs/<path:file_name>")
def view_logs(file_name):
    uid = get_current_user_id()
    fname = safe_filename(file_name)
    log_path = os.path.join(get_user_folder(uid), f"{os.path.splitext(fname)[0]}.log")
    logs = "No logs yet."
    if os.path.exists(log_path):
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            logs = f.read()[-5000:] or "Log file is empty."
    body = f"""
    <div class="card">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
        <h3>📜 Logs: {fname}</h3>
        <a href="{url_for('dashboard')}" class="btn btn-sm">Back to Dashboard</a>
      </div>
      <pre>{logs}</pre>
    </div>"""
    return render_page(body, uid=uid, title=f"Logs - {fname}")


@app.route("/delete/<path:file_name>")
def delete_file(file_name):
    uid = get_current_user_id()
    fname = safe_filename(file_name)
    stop_bot_process(uid, fname)
    fpath = os.path.join(get_user_folder(uid), fname)
    if os.path.exists(fpath):
        os.remove(fpath)
    with DB_LOCK:
        conn = get_db()
        conn.execute("DELETE FROM user_files WHERE user_id=? AND file_name=?", (uid, fname))
        conn.commit()
        conn.close()
    flash(f"Deleted '{fname}'.", "warning")
    return redirect(url_for("dashboard"))


# ======================== ADMIN PANEL (PASSWORD ONLY) ========================
@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        if request.form.get("password") == ADMIN_PASSWORD:
            session["is_admin"] = True
            return redirect(url_for("admin_panel"))
        flash("Wrong admin password!", "danger")
    body = """
    <div class="card auth-box">
      <h2>🛡️ Admin Access</h2>
      <form method="POST">
        <label>Admin Password</label>
        <input type="password" name="password" required placeholder="Enter admin password">
        <button type="submit" class="btn" style="width:100%;">Open Admin Panel</button>
      </form>
    </div>"""
    return render_page(body, title="Admin Login")


@app.route("/admin/logout")
def admin_logout():
    session.pop("is_admin", None)
    return redirect(url_for("dashboard"))


@app.route("/admin")
@admin_required
def admin_panel():
    conn = get_db()
    users = conn.execute("SELECT user_id, created_at FROM users ORDER BY created_at DESC").fetchall()
    plans = conn.execute("SELECT * FROM plans ORDER BY plan_id DESC").fetchall()
    subs = conn.execute("SELECT * FROM subscriptions").fetchall()
    total_files = conn.execute("SELECT COUNT(*) FROM user_files").fetchone()[0]
    conn.close()

    sub_map = {s["user_id"]: s for s in subs}
    active_subs_count = 0
    for s in subs:
        try:
            if datetime.fromisoformat(s["expiry"]) > datetime.now():
                active_subs_count += 1
        except Exception:
            pass

    plan_rows = ""
    for p in plans:
        plan_rows += f"""
        <tr>
          <td>{p['plan_id']}</td><td><b>{p['name']}</b></td><td>{p['file_limit']}</td>
          <td>{p['price']}</td><td>{p['duration']} Days</td>
          <td><a href="{url_for('admin_delete_plan', plan_id=p['plan_id'])}" class="btn btn-danger btn-sm">Delete</a></td>
        </tr>"""

    user_rows = ""
    for u in users:
        s = sub_map.get(u["user_id"])
        sub_txt = '<span class="muted">None</span>'
        if s:
            try:
                exp = datetime.fromisoformat(s["expiry"])
                if exp > datetime.now():
                    sub_txt = f'<span class="badge badge-ok">{s["plan_name"]} ({(exp-datetime.now()).days}d)</span>'
                else:
                    sub_txt = '<span class="badge badge-err">Expired</span>'
            except Exception:
                pass
        user_rows += f"""
        <tr>
          <td><b>{u['user_id']}</b></td><td>{sub_txt}</td>
          <td><a href="{url_for('admin_remove_sub', user_id=u['user_id'])}" class="btn btn-danger btn-sm">Remove Sub</a></td>
        </tr>"""

    body = f"""
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
      <h2>🛡️ Admin Control Panel</h2>
      <a href="{url_for('admin_logout')}" class="btn btn-danger btn-sm">Lock Admin</a>
    </div>
    <div class="grid">
      <div class="card"><div class="muted">Total Visitors / Users</div><div class="stat-val">{len(users)}</div></div>
      <div class="card"><div class="muted">Active Subscriptions</div><div class="stat-val">{active_subs_count}</div></div>
      <div class="card"><div class="muted">Total Hosted Files</div><div class="stat-val">{total_files}</div></div>
      <div class="card"><div class="muted">Running Bots</div><div class="stat-val">{len(bot_scripts)}</div></div>
    </div>

    <div class="grid">
      <div class="card">
        <h3>➕ Add New Plan</h3>
        <form method="POST" action="{url_for('admin_add_plan')}">
          <label>Plan Name</label>
          <input type="text" name="name" required placeholder="e.g. Premium">
          <label>File Limit</label>
          <input type="number" name="file_limit" required value="5">
          <label>Price (e.g. '500 BDT' or '5 USDT')</label>
          <input type="text" name="price" required placeholder="500 BDT">
          <label>Duration (Days)</label>
          <input type="number" name="duration" required value="30">
          <label>Description</label>
          <input type="text" name="description" placeholder="Short feature summary">
          <button type="submit" class="btn btn-success">Add Plan</button>
        </form>
      </div>

      <div class="card">
        <h3>💎 Add / Update User Subscription</h3>
        <form method="POST" action="{url_for('admin_add_sub')}">
          <label>User ID (e.g. U1A2B3C4D)</label>
          <input type="text" name="user_id" required placeholder="U1A2B3C4D">
          <label>Plan Name</label>
          <input type="text" name="plan_name" required placeholder="e.g. VIP">
          <label>File Limit</label>
          <input type="number" name="file_limit" required value="10">
          <label>Days</label>
          <input type="number" name="days" required value="30">
          <button type="submit" class="btn">Activate Subscription</button>
        </form>
      </div>
    </div>

    <div class="card">
      <h3>📦 Manage Plans</h3>
      <table>
        <thead><tr><th>ID</th><th>Name</th><th>Limit</th><th>Price</th><th>Duration</th><th>Action</th></tr></thead>
        <tbody>{plan_rows or '<tr><td colspan="6" class="muted">No plans.</td></tr>'}</tbody>
      </table>
    </div>

    <div class="card">
      <h3>👥 Users</h3>
      <table>
        <thead><tr><th>User ID</th><th>Subscription</th><th>Action</th></tr></thead>
        <tbody>{user_rows}</tbody>
      </table>
    </div>"""
    return render_page(body, title="Admin Panel")


@app.route("/admin/add_plan", methods=["POST"])
@admin_required
def admin_add_plan():
    name = request.form.get("name", "").strip()
    limit = int(request.form.get("file_limit", 5))
    price = request.form.get("price", "5 USDT").strip()
    duration = int(request.form.get("duration", 30))
    desc = request.form.get("description", "").strip()
    with DB_LOCK:
        conn = get_db()
        conn.execute(
            "INSERT INTO plans (name, file_limit, price, duration, description) VALUES (?, ?, ?, ?, ?)",
            (name, limit, price, duration, desc),
        )
        conn.commit()
        conn.close()
    flash(f"Plan '{name}' added!", "success")
    return redirect(url_for("admin_panel"))


@app.route("/admin/delete_plan/<int:plan_id>")
@admin_required
def admin_delete_plan(plan_id):
    with DB_LOCK:
        conn = get_db()
        conn.execute("DELETE FROM plans WHERE plan_id=?", (plan_id,))
        conn.commit()
        conn.close()
    flash("Plan deleted.", "warning")
    return redirect(url_for("admin_panel"))


@app.route("/admin/add_sub", methods=["POST"])
@admin_required
def admin_add_sub():
    uid = request.form.get("user_id", "").strip()
    pname = request.form.get("plan_name", "VIP").strip()
    flimit = int(request.form.get("file_limit", 5))
    days = int(request.form.get("days", 30))
    expiry = datetime.now() + timedelta(days=days)
    with DB_LOCK:
        conn = get_db()
        conn.execute("INSERT OR IGNORE INTO users (user_id, created_at) VALUES (?, ?)", (uid, datetime.now().isoformat()))
        conn.execute(
            "INSERT OR REPLACE INTO subscriptions (user_id, plan_name, file_limit, expiry) VALUES (?, ?, ?, ?)",
            (uid, pname, flimit, expiry.isoformat()),
        )
        conn.commit()
        conn.close()
    flash(f"Subscription '{pname}' activated for {uid} ({days} days).", "success")
    return redirect(url_for("admin_panel"))


@app.route("/admin/remove_sub/<string:user_id>")
@admin_required
def admin_remove_sub(user_id):
    with DB_LOCK:
        conn = get_db()
        conn.execute("DELETE FROM subscriptions WHERE user_id=?", (user_id,))
        conn.commit()
        conn.close()
    flash(f"Removed subscription for {user_id}.", "warning")
    return redirect(url_for("admin_panel"))


# ======================== CLEANUP & RUN ========================
def cleanup():
    for key in list(bot_scripts.keys()):
        try:
            uid, fname = key.split("_", 1)
            stop_bot_process(uid, fname)
        except Exception:
            pass


atexit.register(cleanup)

if __name__ == "__main__":
    init_db()
    print(f"Starting {APP_NAME} on http://0.0.0.0:{PORT}")
    app.run(host="0.0.0.0", port=PORT, debug=False)
