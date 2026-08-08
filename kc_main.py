import os
import sqlite3
import time
import requests
import subprocess
import sys
import signal
from datetime import datetime
from flask import Flask, render_template, request, jsonify, redirect, url_for

# Config
DB_FILE = "bot_data.db"
UID_FILE = "uid.txt"
FIREBASE_DATABASE_URL = "https://axc-corp-cce42-default-rtdb.asia-southeast1.firebasedatabase.app/users.json"
PROXY_PORT = 8080

app = Flask(__name__)
proxy_process = None

@app.template_filter('ctime')
def timectime(s):
    return datetime.fromtimestamp(int(s)).strftime('%Y-%m-%d %H:%M:%S')

# ==================== PROXY MANAGEMENT ====================
def start_proxy():
    global proxy_process
    if proxy_process and proxy_process.poll() is None:
        return True
    
    script_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "interceptor.py")
    cmd = [
        sys.executable, "-c",
        f"import sys; from mitmproxy.tools.main import mitmdump; sys.argv = ['mitmdump', '-s', r'{script_path}', '-p', '{PROXY_PORT}', '--listen-host', '0.0.0.0', '--set', 'block_global=false']; mitmdump()"
    ]
    try:
        proxy_process = subprocess.Popen(cmd, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == 'nt' else 0)
        return True
    except Exception as e:
        print(f"Error starting proxy: {e}")
        return False

def stop_proxy():
    global proxy_process
    if proxy_process:
        if os.name == 'nt':
            subprocess.call(['taskkill', '/F', '/T', '/PID', str(proxy_process.pid)])
        else:
            os.killpg(os.getpgid(proxy_process.pid), signal.SIGTERM)
        proxy_process = None
        return True
    return False

def get_proxy_status():
    if proxy_process and proxy_process.poll() is None:
        return "Running"
    return "Stopped"

# ==================== DATABASE HELPERS ====================
def get_db_connection():
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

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

# ==================== UID MANAGEMENT ====================
def check_uid_from_firebase(uid: str) -> bool:
    try:
        response = requests.get(FIREBASE_DATABASE_URL, timeout=5)
        if response.status_code == 200:
            data = response.json()
            if data:
                for user_data in data.values():
                    uids_list = user_data.get('uids', [])
                    if isinstance(uids_list, list):
                        for uid_data in uids_list:
                            if isinstance(uid_data, dict) and 'uid' in uid_data:
                                if str(uid_data['uid']) == uid: return True
                            elif isinstance(uid_data, str):
                                if uid_data == uid: return True
    except: pass
    return False

def get_local_uids():
    uids = []
    if os.path.exists(UID_FILE):
        with open(UID_FILE, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    uids.append(line)
    return uids

def add_local_uid(uid):
    uid = str(uid).strip()
    if not uid: return False
    uids = get_local_uids()
    if uid in uids: return True
    with open(UID_FILE, 'a', encoding='utf-8') as f:
        f.write(f"\n{uid}")
    return True

def delete_local_uid(uid):
    uids = get_local_uids()
    if uid not in uids: return False
    uids.remove(uid)
    with open(UID_FILE, 'w', encoding='utf-8') as f:
        f.write("\n".join(uids))
    return True

# ==================== ROUTES ====================
@app.route('/')
def index():
    stats = get_stats()
    logs = get_recent_logs(10)
    local_uids = get_local_uids()
    proxy_status = get_proxy_status()
    return render_template('index.html', stats=stats, logs=logs, uids=local_uids, proxy_status=proxy_status, proxy_port=PROXY_PORT)

# ===== NEW ROUTES FOR THE TEMPLATES =====
@app.route('/logs')
def logs_page():
    logs = get_recent_logs(100)
    return render_template('logs.html', logs=logs, proxy_status=get_proxy_status())

@app.route('/uids')
def uids_page():
    local_uids = get_local_uids()
    uid_data = []
    for uid in local_uids:
        in_firebase = check_uid_from_firebase(uid)
        uid_data.append({
            'uid': uid,
            'source': 'firebase' if in_firebase else 'local',
            'history': []
        })
    return render_template('uids.html', uids=uid_data, proxy_status=get_proxy_status())
# ========================================

@app.route('/api/proxy/start')
def api_start_proxy():
    if start_proxy():
        return jsonify({"status": "success", "proxy_status": "Running"})
    return jsonify({"status": "error", "message": "Failed to start proxy"}), 500

@app.route('/api/proxy/stop')
def api_stop_proxy():
    if stop_proxy():
        return jsonify({"status": "success", "proxy_status": "Stopped"})
    return jsonify({"status": "error", "message": "Failed to stop proxy"}), 500

@app.route('/api/proxy/status')
def api_proxy_status():
    return jsonify({"proxy_status": get_proxy_status(), "port": PROXY_PORT})

@app.route('/api/stats')
def api_stats():
    return jsonify(get_stats())

@app.route('/api/logs')
def api_logs():
    logs = get_recent_logs(20)
    return jsonify([dict(row) for row in logs])

@app.route('/api/uids/add', methods=['POST'])
def api_add_uid():
    uid = request.form.get('uid')
    if add_local_uid(uid):
        return jsonify({"status": "success"})
    return jsonify({"status": "error", "message": "Failed to add UID"}), 400

@app.route('/api/uids/delete/<uid>', methods=['DELETE'])
def api_delete_uid(uid):
    if delete_local_uid(uid):
        return jsonify({"status": "success"})
    return jsonify({"status": "error", "message": "UID not found"}), 404

@app.route('/api/uids/bulk', methods=['POST'])
def api_bulk_uids():
    data = request.get_json()
    uids = data.get('uids', [])
    added = []
    failed = []
    for uid in uids:
        if add_local_uid(uid):
            added.append(uid)
        else:
            failed.append(uid)
    return jsonify({"status": "success", "added": added, "failed": failed})

@app.route('/api/uids/check/<uid>')
def api_check_uid(uid):
    is_local = uid in get_local_uids()
    is_firebase = check_uid_from_firebase(uid)
    return jsonify({
        "uid": uid,
        "authorized": is_local or is_firebase,
        "source": "local" if is_local else ("firebase" if is_firebase else "none")
    })

@app.route('/api/logs/clear', methods=['POST'])
def api_clear_logs():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM login_logs")
    conn.commit()
    conn.close()
    return jsonify({"status": "success"})

@app.route('/api/stats/reset', methods=['POST'])
def api_reset_stats():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("UPDATE stats SET value = 0")
    conn.commit()
    conn.close()
    return jsonify({"status": "success"})

if __name__ == '__main__':
    # Initialize DB if not exists
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS login_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT, ip TEXT, ts INTEGER, status TEXT)")
    cur.execute("CREATE TABLE IF NOT EXISTS stats (key TEXT PRIMARY KEY, value INTEGER)")
    for k in ("total", "allowed", "blocked"):
        cur.execute("INSERT OR IGNORE INTO stats (key, value) VALUES (?, ?)", (k, 0))
    conn.commit()
    conn.close()

    print("Website running on http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, debug=True)