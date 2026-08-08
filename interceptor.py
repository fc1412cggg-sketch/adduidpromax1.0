import sys
import io
import os
import time
import sqlite3
import requests
import copy
import json
from mitmproxy import http
from common.utils import aes_decrypt, encrypt_api, get_available_room, CrEaTe_ProTo

# ==================== CONFIG ====================
UID_FILE = "uid.txt"
WHITELIST_MSG = "[ff0000]UID NOT AUTHORIZED\n\n[00ff00]Contact AXC X CHEATS OWNER\n X-aman\n\n[ffffff]UID: {uid} ."
FIREBASE_DATABASE_URL = "https://axc-corp-cce42-default-rtdb.asia-southeast1.firebasedatabase.app/users.json"
DB_FILE = "bot_data.db"

# Same MOBILE_PROTO as main.py
MOBILE_PROTO = "25f16c42b17c8239fccb04095cf57404c3b0bb26906e7ba86f20ce787935f3b9eea0e0cf108b16269a322d06d9cadf6b4e6822d26490eb78ac78ea85705321894d288f6517b2a17b6027ebfd00ed9b336a2ec1c6bed513c218e0bb142bbc045782b578328fe0cea774f6e60f3e278794110dc58ed62a87948fc4005882a1ac2a10d18762c6789d2c148d1924b3e04eff87b8538dfc5f8bfe8ff503dc2849f2343fa13bb892005d68bad712508475f1735869b65b24a48f96c95937794363497b7897600cf8786407d6d8bc01d87eaee4a00da554fc96b6f415119e29efe1fe491c244edcc3091e5a2148954e870a3a1c5cddcf022ca8453a030013b4f2a8dd18d8e5e5be88c04cab6c0933d96bcc44600f619b424e89f95f979b46f457e51d6742a4398ca4c8d4b9f5a3e8c9c3c08363bfcd8d072518973c099abf69958e130b027f36dc007d449e544037f61a21fbd7735c2014028c3d29ccefcf3a25f2a65bd574f75a8ac8325106b75155ede5ee1919fbc12b3d86f34e564f3728cdf8165d399f1de23a2cee57ec283d36e1525d2392cbcffd5a3bf7766867eda25720864aeb06c729bc9fe254059376fcd70e4879ea6f77355948843585e6380c220793065084ecb64a8596183815c297d5bf878927a5205c57601ea87bbf7451d3c4d83ffdaec2f891e9da8959cfc5a655c5be056712538eee05518dfa80072a4c27d2203c2fd3c5dd2b20c0fbb1f2fd7db64d5d3e08e7141a3093007909f98c7984dcc940e9000ac573af6cd81f78d8e20f2fb0b34e6bf01dee9100f458019641dc854920cd8be6f5599e239d68e4b5fef9c257710f4b4009b45086391c6cda3314638dae22a96cfeedf97b52d1fa6c30195f2ce4b1064db23929a38a1103d3d4edd6c9e29203a7b1ba975b681fbcff1e4c6d910dc9e98a02339d1d7d748c877a9726dd653547c8442aa12577a62954c19c24857ea605decf1ede72ce5b159398bd4082cafeaad73cdb5563c45f9476b6069f87dec9e0c18fa2c944806f35c8a07f52e3bf66b545f5457e06d04754a869388596f1653cf951caae15f2d48191ec8db0ec813682cbda38b4aaa3defcef332256fa549ff4fcc9f0b7e08f5c71d4ce6bc366f960e15c0018526b93c58f445e339b14ba5b296c546314de30f2c66508bf4436b6787b095603b918aaff638711ddb8255e1e782d299f48aa9fba0b334cff16e3cc1c43225e17cc51f39215e0d2c2afceaed18358787074475d928a6665130bb8cff4a901a7b8f5ec67298fb9b4d665a0182a11abb55109b838c58ebcb56e29c617fb82b1e1a7c49b934de0d12bd4775ae8abd216848a6cea02ebc44fcd14a7aa9ac09b641fee138d5cad7eeb0a3c23df06846f2bfc8c0a87e4a884915909726c"

# ==================== LOAD TEMPLATES ====================
try:
    decrypted_bytes = aes_decrypt(MOBILE_PROTO)
    decrypted_hex = decrypted_bytes.hex()
    proto_json = get_available_room(decrypted_hex)
    proto_fields = json.loads(proto_json)
    proto_template = copy.deepcopy(proto_fields)
except Exception:
    proto_template = {}

try:
    decrypted_bytes1 = aes_decrypt(MOBILE_PROTO)
    decrypted_hex1 = decrypted_bytes1.hex()
    proto_json1 = get_available_room(decrypted_hex1)
    proto_fields1 = json.loads(proto_json1)
    proto_template1 = copy.deepcopy(proto_fields1)
except Exception:
    proto_template1 = {}

db = sqlite3.connect(DB_FILE, check_same_thread=False)
cur = db.cursor()

def inc_stat(name: str):
    cur.execute("UPDATE stats SET value = value + 1 WHERE key=?", (name,))
    db.commit()

def log_login_db(uid: str, ip: str, status: str):
    ts = int(time.time())
    cur.execute("INSERT INTO login_logs (uid, ip, ts, status) VALUES (?, ?, ?, ?)", (uid, ip, ts, status))
    db.commit()

def checkUIDExists(uid: str) -> bool:
    uid = str(uid).strip()
    # Check File
    if os.path.exists(UID_FILE):
        with open(UID_FILE, 'r', encoding='utf-8') as f:
            if uid in [l.strip() for l in f if l.strip() and not l.startswith('#')]:
                return True
    # Check Firebase
    try:
        response = requests.get(FIREBASE_DATABASE_URL, timeout=5)
        if response.status_code == 200:
            data = response.json()
            if data:
                for user_data in data.values():
                    uids_list = user_data.get('uids', [])
                    if isinstance(uids_list, list):
                        for uid_data in uids_list:
                            if (isinstance(uid_data, dict) and str(uid_data.get('uid')) == uid) or \
                               (isinstance(uid_data, str) and uid_data == uid):
                                return True
    except: pass
    return False

class MajorLoginInterceptor:
    def request(self, flow: http.HTTPFlow) -> None:
        if flow.request.method.upper() == "POST" and "/MajorLogin" in flow.request.path:
            try:
                request_bytes = flow.request.content
                request_hex = request_bytes.hex()
                decrypted_bytes = aes_decrypt(request_hex)
                decrypted_hex = decrypted_bytes.hex()
                proto_json = get_available_room(decrypted_hex)
                proto_fields = json.loads(proto_json)

                uid = None
                access_token = None
                open_id = None
                main_active_platform = None
                version_field = None
                event_time = None

                for field_num in ["1", "2", "3"]:
                    if field_num in proto_fields and isinstance(proto_fields[field_num], dict) and "data" in proto_fields[field_num]:
                        potential_uid = str(proto_fields[field_num]["data"])
                        if potential_uid.isdigit() and len(potential_uid) > 5:
                            uid = potential_uid
                            break

                if "3" in proto_fields and isinstance(proto_fields["3"], dict) and "data" in proto_fields["3"]:
                    event_time = str(proto_fields["3"]["data"])
                if "7" in proto_fields and isinstance(proto_fields["7"], dict) and "data" in proto_fields["7"]:
                    version_field = str(proto_fields["7"]["data"])
                if "29" in proto_fields and isinstance(proto_fields["29"], dict) and "data" in proto_fields["29"]:
                    access_token = str(proto_fields["29"]["data"])
                if "22" in proto_fields and isinstance(proto_fields["22"], dict) and "data" in proto_fields["22"]:
                    open_id = str(proto_fields["22"]["data"])
                
                if "99" in proto_fields and isinstance(proto_fields["99"], dict) and "data" in proto_fields["99"]:
                    main_active_platform = str(proto_fields["99"]["data"])
                elif "100" in proto_fields and isinstance(proto_fields["100"], dict) and "data" in proto_fields["100"]:
                    main_active_platform = str(proto_fields["100"]["data"])

                modified_proto = copy.deepcopy(proto_template)

                if event_time: modified_proto.setdefault("3", {"wire_type": "string"})["data"] = event_time
                if version_field: modified_proto.setdefault("7", {"wire_type": "string"})["data"] = version_field
                else: modified_proto.setdefault("7", {"wire_type": "string"})["data"] = "1.120.3"

                if "29" in modified_proto: modified_proto["29"]["data"] = access_token or modified_proto["29"].get("data", "")
                if "22" in modified_proto: modified_proto["22"]["data"] = open_id or modified_proto["22"].get("data", "")

                platform_value = main_active_platform or modified_proto.get("99", {}).get("data", "4")
                for k in ["99", "100"]:
                    wt = "string"
                    if k in proto_fields: wt = proto_fields[k].get("wire_type", "string")
                    modified_proto[k] = {"wire_type": wt, "data": platform_value}

                proto_bytes = CrEaTe_ProTo(modified_proto)
                hex_data = encrypt_api(proto_bytes)
                flow.request.content = bytes.fromhex(hex_data)
            except: pass

        elif flow.request.method.upper() == "POST" and "/GetLoginData" in flow.request.path:
            try:
                request_bytes = flow.request.content
                request_hex = request_bytes.hex()
                decrypted_bytes = aes_decrypt(request_hex)
                decrypted_hex = decrypted_bytes.hex()
                proto_json = get_available_room(decrypted_hex)
                proto_fields = json.loads(proto_json)

                access_token = None
                open_id = None
                client_version = None
                main_active_platform = None

                if "29" in proto_fields: access_token = str(proto_fields["29"].get("data"))
                if "22" in proto_fields: open_id = str(proto_fields["22"].get("data"))
                if "99" in proto_fields: main_active_platform = str(proto_fields["99"].get("data"))
                elif "100" in proto_fields: main_active_platform = str(proto_fields["100"].get("data"))
                if "7" in proto_fields: client_version = str(proto_fields["7"].get("data"))

                modified_proto = copy.deepcopy(proto_template1)
                if client_version: modified_proto.setdefault("7", {"wire_type": "string"})["data"] = client_version
                else: modified_proto.setdefault("7", {"wire_type": "string"})["data"] = "1.120.3"

                if "29" in modified_proto: modified_proto["29"]["data"] = access_token or modified_proto["29"].get("data", "")
                if "22" in modified_proto: modified_proto["22"]["data"] = open_id or modified_proto["22"].get("data", "")

                platform_value = main_active_platform or modified_proto.get("99", {}).get("data", "0")
                for k in ["99", "100"]:
                    wt = "string"
                    if k in proto_fields: wt = proto_fields[k].get("wire_type", "string")
                    modified_proto[k] = {"wire_type": wt, "data": platform_value}

                proto_bytes = CrEaTe_ProTo(modified_proto)
                hex_data = encrypt_api(proto_bytes)
                flow.request.content = bytes.fromhex(hex_data)
            except: pass

    def response(self, flow: http.HTTPFlow) -> None:
        if flow.request.method.upper() == "POST" and "majorlogin" in flow.request.path.lower():
            inc_stat("total")
            try:
                respBody = flow.response.content.hex()
                proto_json = get_available_room(respBody)
                proto_fields = json.loads(proto_json)

                uid = None
                for field_num in ["1", "2", "3"]:
                    if field_num in proto_fields and "data" in proto_fields[field_num]:
                        potential_uid = str(proto_fields[field_num]["data"])
                        if potential_uid.isdigit() and len(potential_uid) > 5:
                            uid = potential_uid
                            break

                if not uid: return

                client_ip = flow.client_conn.peername[0] if flow.client_conn and flow.client_conn.peername else "0.0.0.0"

                if not checkUIDExists(uid):
                    inc_stat("blocked")
                    log_login_db(uid, client_ip, "BLOCKED")
                    flow.response.content = WHITELIST_MSG.format(uid=uid).encode()
                    flow.response.status_code = 400
                    flow.response.headers["Content-Type"] = "text/plain"
                else:
                    inc_stat("allowed")
                    log_login_db(uid, client_ip, "ALLOWED")
            except: pass

addons = [MajorLoginInterceptor()]
