import os
import sqlite3
import time
import requests
import subprocess
import sys
import signal
import json
import secrets
from datetime import datetime
from flask import Flask, render_template, request, jsonify, redirect, url_for, flash

# ==================== CONFIG ====================
# Get the directory where this script is located
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.abspath(os.environ.get("DATA_DIR", BASE_DIR))
os.makedirs(DATA_DIR, exist_ok=True)
DB_FILE = os.path.join(DATA_DIR, "bot_data.db")
UID_FILE = os.path.join(DATA_DIR, "kc_uid.txt")
INTERCEPTOR_SCRIPT = os.path.join(BASE_DIR, "interceptor.py")
FIREBASE_DATABASE_URL = os.environ.get(
    "FIREBASE_DATABASE_URL",
    "https://axc-corp-cce42-default-rtdb.asia-southeast1.firebasedatabase.app/users.json",
)
PROXY_PORT = int(os.environ.get("PROXY_PORT", "8080"))
PROXY_ENABLED = os.environ.get("ENABLE_PROXY", "0").strip().lower() in {"1", "true", "yes", "on"}

app = Flask(__name__, template_folder=os.path.join(BASE_DIR, "templates"))
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

proxy_process = None

# ==================== TEMPLATE FILTERS ====================
@app.template_filter('ctime')
def timectime(s):
    try:
        return datetime.fromtimestamp(int(s)).strftime('%Y-%m-%d %H:%M:%S')
    except:
        return 'Invalid date'

@app.template_filter('status_badge')
def status_badge(status):
    badges = {
        'ALLOWED': 'success',
        'BLOCKED': 'danger',
        'PENDING': 'warning'
    }
    return badges.get(status, 'secondary')

# ==================== PROXY MANAGEMENT ====================
def start_proxy():
    global proxy_process
    if not PROXY_ENABLED:
        print("⚠️ Proxy is disabled. Set ENABLE_PROXY=1 only on a host that can expose the proxy port and has all proxy dependencies.")
        return False
    if proxy_process and proxy_process.poll() is None:
        return True
    
    script_path = INTERCEPTOR_SCRIPT
    
    # Check if interceptor.py exists
    if not os.path.exists(script_path):
        print(f"❌ Error: {script_path} not found!")
        return False
    
    cmd = [
        sys.executable, "-c",
        f"import sys; from mitmproxy.tools.main import mitmdump; sys.argv = ['mitmdump', '-s', r'{script_path}', '-p', '{PROXY_PORT}', '--listen-host', '0.0.0.0', '--set', 'block_global=false']; mitmdump()"
    ]
    try:
        if os.name == 'nt':
            proxy_process = subprocess.Popen(cmd, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        else:
            proxy_process = subprocess.Popen(cmd, preexec_fn=os.setsid)
        print(f"✅ Proxy started on port {PROXY_PORT}")
        return True
    except Exception as e:
        print(f"❌ Error starting proxy: {e}")
        return False

def stop_proxy():
    global proxy_process
    if proxy_process:
        try:
            if os.name == 'nt':
                subprocess.call(['taskkill', '/F', '/T', '/PID', str(proxy_process.pid)], 
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                os.killpg(os.getpgid(proxy_process.pid), signal.SIGTERM)
        except:
            pass
        proxy_process = None
        print("✅ Proxy stopped")
        return True
    return False

def get_proxy_status():
    if not PROXY_ENABLED:
        return "Unavailable"
    if proxy_process and proxy_process.poll() is None:
        return "Running"
    return "Stopped"

def restart_proxy():
    stop_proxy()
    time.sleep(1)
    return start_proxy()

# ==================== DATABASE HELPERS ====================
def get_db_connection():
    conn = sqlite3.connect(DB_FILE, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    return conn

def init_db():
    conn = get_db_connection()
    cur = conn.cursor()
    
    cur.execute("""
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            uid TEXT,
            ip TEXT,
            ts INTEGER,
            status TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS stats (
            key TEXT PRIMARY KEY,
            value INTEGER
        )
    """)
    
    for k in ("total", "allowed", "blocked"):
        cur.execute("INSERT OR IGNORE INTO stats (key, value) VALUES (?, ?)", (k, 0))
    
    conn.commit()
    conn.close()
    print("✅ Database initialized")

def get_stats():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT key, value FROM stats")
    rows = cur.fetchall()
    stats = {row['key']: row['value'] for row in rows}
    conn.close()
    return stats

def get_recent_logs(limit=20):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM login_logs ORDER BY ts DESC LIMIT ?", (limit,))
    rows = cur.fetchall()
    conn.close()
    return rows

def get_all_logs():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM login_logs ORDER BY ts DESC")
    rows = cur.fetchall()
    conn.close()
    return rows

def clear_logs():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM login_logs")
    conn.commit()
    conn.close()

def reset_stats():
    conn = get_db_connection()
    cur = conn.cursor()
    for k in ("total", "allowed", "blocked"):
        cur.execute("UPDATE stats SET value = 0 WHERE key=?", (k,))
    conn.commit()
    conn.close()

# ==================== UID MANAGEMENT ====================
def check_uid_from_firebase(uid: str) -> bool:
    try:
        response = requests.get(FIREBASE_DATABASE_URL, timeout=10)
        response.raise_for_status()
        data = response.json()

        if isinstance(data, dict):
            users = data.values()
        elif isinstance(data, list):
            users = data
        else:
            users = []

        for user_data in users:
            if not isinstance(user_data, dict):
                continue
            uids_list = user_data.get('uids', [])
            if not isinstance(uids_list, list):
                continue
            for uid_data in uids_list:
                if isinstance(uid_data, dict) and str(uid_data.get('uid', '')) == uid:
                    return True
                if isinstance(uid_data, str) and uid_data == uid:
                    return True
    except (requests.RequestException, ValueError) as e:
        print(f"[Firebase] Error: {e}")
    return False

def get_local_uids():
    uids = []
    if os.path.exists(UID_FILE):
        try:
            with open(UID_FILE, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        uids.append(line)
        except:
            pass
    return uids

def add_local_uid(uid):
    uid = str(uid).strip()
    if not uid or not uid.isdigit():
        return False
    uids = get_local_uids()
    if uid in uids:
        return True
    with open(UID_FILE, 'a', encoding='utf-8') as f:
        f.write(f"\n{uid}")
    return True

def delete_local_uid(uid):
    uids = get_local_uids()
    if uid not in uids:
        return False
    uids.remove(uid)
    with open(UID_FILE, 'w', encoding='utf-8') as f:
        f.write("\n".join(uids))
    return True

def get_uid_info(uid):
    is_local = uid in get_local_uids()
    is_firebase = False if is_local else check_uid_from_firebase(uid)
    
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT status, COUNT(*) as count FROM login_logs WHERE uid=? GROUP BY status", (uid,))
    history = cur.fetchall()
    conn.close()
    
    return {
        'uid': uid,
        'authorized': is_local or is_firebase,
        'source': 'local' if is_local else ('firebase' if is_firebase else 'none'),
        'history': [dict(row) for row in history]
    }

def ensure_storage():
    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.exists(UID_FILE):
        with open(UID_FILE, 'w', encoding='utf-8'):
            pass
    init_db()


# Initialize storage when imported by Gunicorn/Render.
ensure_storage()


@app.context_processor
def inject_runtime_status():
    return {
        "proxy_status": get_proxy_status(),
        "proxy_port": PROXY_PORT,
        "proxy_enabled": PROXY_ENABLED,
    }


# ==================== ROUTES ====================
@app.route('/')
def index():
    stats = get_stats()
    logs = get_recent_logs(10)
    local_uids = get_local_uids()
    proxy_status = get_proxy_status()
    
    return render_template('index.html',
        stats=stats,
        logs=logs,
        uids=local_uids,
        proxy_status=proxy_status,
        proxy_port=PROXY_PORT
    )

@app.route('/logs')
def logs_page():
    logs = get_all_logs()
    return render_template('logs.html', logs=logs)

@app.route('/uids')
def uids_page():
    local_uids = get_local_uids()
    uid_details = []
    for uid in local_uids:
        uid_details.append(get_uid_info(uid))
    return render_template('uids.html', uids=uid_details)

# ==================== API ROUTES ====================
@app.route('/api/proxy/start', methods=['POST'])
def api_start_proxy():
    if not PROXY_ENABLED:
        return jsonify({
            "status": "disabled",
            "message": "Proxy mode is disabled on this deployment. Render exposes the web service port, not the separate MITM proxy port."
        }), 503
    if start_proxy():
        return jsonify({"status": "success", "proxy_status": "Running", "port": PROXY_PORT})
    return jsonify({"status": "error", "message": "Failed to start proxy"}), 500

@app.route('/api/proxy/stop', methods=['POST'])
def api_stop_proxy():
    if not PROXY_ENABLED:
        return jsonify({"status": "disabled", "message": "Proxy mode is disabled on this deployment."}), 503
    if stop_proxy():
        return jsonify({"status": "success", "proxy_status": "Stopped"})
    return jsonify({"status": "error", "message": "Proxy is not running"}), 409

@app.route('/api/proxy/restart', methods=['POST'])
def api_restart_proxy():
    if not PROXY_ENABLED:
        return jsonify({"status": "disabled", "message": "Proxy mode is disabled on this deployment."}), 503
    if restart_proxy():
        return jsonify({"status": "success", "proxy_status": "Running", "port": PROXY_PORT})
    return jsonify({"status": "error", "message": "Failed to restart proxy"}), 500

@app.route('/api/proxy/status')
def api_proxy_status():
    return jsonify({
        "proxy_status": get_proxy_status(),
        "port": PROXY_PORT,
        "running": get_proxy_status() == "Running",
        "enabled": PROXY_ENABLED
    })

@app.route('/api/stats')
def api_stats():
    return jsonify(get_stats())

@app.route('/api/logs')
def api_logs():
    limit = request.args.get('limit', 50, type=int) or 50
    limit = max(1, min(limit, 500))
    logs = get_recent_logs(limit)
    return jsonify([dict(row) for row in logs])

@app.route('/api/logs/clear', methods=['POST'])
def api_clear_logs():
    clear_logs()
    return jsonify({"status": "success", "message": "Logs cleared"})

@app.route('/api/stats/reset', methods=['POST'])
def api_reset_stats():
    reset_stats()
    return jsonify({"status": "success", "message": "Stats reset"})

@app.route('/api/uids')
def api_get_uids():
    return jsonify(get_local_uids())

@app.route('/api/uids/add', methods=['POST'])
def api_add_uid():
    data = request.get_json(silent=True) or request.form
    uid = data.get('uid')
    if not uid:
        return jsonify({"status": "error", "message": "UID is required"}), 400
    if add_local_uid(uid):
        return jsonify({"status": "success", "message": f"UID {uid} added"})
    return jsonify({"status": "error", "message": "Failed to add UID"}), 400

@app.route('/api/uids/delete/<uid>', methods=['DELETE'])
def api_delete_uid(uid):
    if delete_local_uid(uid):
        return jsonify({"status": "success", "message": f"UID {uid} deleted"})
    return jsonify({"status": "error", "message": "Failed to delete UID"}), 400

@app.route('/api/uids/check/<uid>')
def api_check_uid(uid):
    info = get_uid_info(uid)
    return jsonify(info)

@app.route('/api/uids/bulk', methods=['POST'])
def api_bulk_uids():
    data = request.get_json(silent=True) or {}
    uids = data.get('uids', [])
    if not uids:
        return jsonify({"status": "error", "message": "No UIDs provided"}), 400
    
    added = []
    failed = []
    for uid in uids:
        if add_local_uid(uid):
            added.append(uid)
        else:
            failed.append(uid)
    
    return jsonify({
        "status": "success",
        "added": added,
        "failed": failed,
        "total": len(added)
    })

@app.route('/health')
def health():
    return jsonify({"status": "healthy", "timestamp": time.time()})

# ==================== MAIN ====================
if __name__ == '__main__':
    print("=" * 60)
    print("   🚀 AXC UID BYPASS DASHBOARD v2.0")
    print("=" * 60)
    
    # Initialize database
    init_db()
    
    # Check if UID file exists
    if not os.path.exists(UID_FILE):
        print(f"⚠️ UID file '{UID_FILE}' not found. Creating empty file...")
        with open(UID_FILE, 'w') as f:
            pass
    
    # Check if interceptor exists
    if not os.path.exists(INTERCEPTOR_SCRIPT):
        print(f"⚠️ Interceptor script not found at: {INTERCEPTOR_SCRIPT}")
        print("   Proxy will not work without it!")
    
    print(f"   📁 Database: {DB_FILE}")
    print(f"   📋 UID File: {UID_FILE}")
    print(f"   📄 Interceptor: {INTERCEPTOR_SCRIPT}")
    print(f"   🌐 Proxy Port: {PROXY_PORT}")
    print(f"   🔥 Firebase: {FIREBASE_DATABASE_URL}")
    print("=" * 60)
    port = int(os.environ.get('PORT', '5000'))
    print("   🌐 Dashboard running on:")
    print(f"   ➡️  http://localhost:{port}")
    print(f"   ➡️  http://127.0.0.1:{port}")
    print("=" * 60)
    print("   Press CTRL+C to stop the server")
    print("=" * 60)
    
    try:
        app.run(host='0.0.0.0', port=port, debug=False, threaded=True)
    except Exception as e:
        print(f"❌ Error starting server: {e}")
        input("Press Enter to exit...")