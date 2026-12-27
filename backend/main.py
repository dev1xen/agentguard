import os, json, time, uuid, sqlite3, hashlib, secrets, smtplib, difflib, shutil, asyncio, pathlib
from email.message import EmailMessage
from email.utils import getaddresses
from datetime import datetime
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Header, Query
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import yaml

import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from backend.detector import scan_payload

app = FastAPI(title="AgentGuard Zero-Trust Proxy")

ADMIN_TOKEN = os.environ.get("AGENTGUARD_TOKEN") or secrets.token_urlsafe(16)
print(f"\n🔐 [AgentGuard Security] Admin/WS Token: {ADMIN_TOKEN}\n")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

IS_VERCEL = bool(os.environ.get("VERCEL"))
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

if IS_VERCEL:
    DB_PATH = "/tmp/audit_chain.db"
    SANDBOX_ROOT = "/tmp/sandbox_files"
    if not os.path.exists(SANDBOX_ROOT):
        src_sandbox = os.path.join(BASE_DIR, "sandbox_files")
        if os.path.exists(src_sandbox):
            shutil.copytree(src_sandbox, SANDBOX_ROOT)
        else:
            os.makedirs(SANDBOX_ROOT, exist_ok=True)
else:
    DB_PATH = "audit_chain.db"
    SANDBOX_ROOT = os.path.realpath("sandbox_files")

BACKUP_DIR = os.path.join(SANDBOX_ROOT, ".backups")
os.makedirs(BACKUP_DIR, exist_ok=True)

GMAIL_USER = os.environ.get("GMAIL_USER", "")
GMAIL_APP_PASS = os.environ.get("GMAIL_APP_PASS", "")
APPROVAL_TTL_SEC = int(os.environ.get("AGENTGUARD_TTL", "120"))
MAX_READ = 1_000_000
GENESIS = "GENESIS_00000000"
GENESIS_DEC = "GENESIS_DEC_0000"

# ───────────────────────── database ─────────────────────────
def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            id TEXT UNIQUE, time TEXT, tool TEXT, args TEXT, status TEXT,
            risk INTEGER, reason TEXT, trust_score INTEGER, prev_hash TEXT, hash TEXT,
            preview TEXT DEFAULT '', payload_hash TEXT DEFAULT '', pre_state_hash TEXT DEFAULT '',
            backup_path TEXT DEFAULT '', expires_at REAL DEFAULT 0,
            init_status TEXT DEFAULT '', init_reason TEXT DEFAULT ''
        )""")
    for col, typ in [("preview","TEXT DEFAULT ''"),("payload_hash","TEXT DEFAULT ''"),("pre_state_hash","TEXT DEFAULT ''"),
                     ("backup_path","TEXT DEFAULT ''"),("expires_at","REAL DEFAULT 0"),
                     ("init_status","TEXT DEFAULT ''"),("init_reason","TEXT DEFAULT ''")]:
        try:
            conn.execute(f"ALTER TABLE events ADD COLUMN {col} {typ}")
        except sqlite3.OperationalError:
            pass
    # Decisions are append-only and hash-chained, so a later status change can be proven, not just overwritten.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS decisions (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT, status TEXT, reason TEXT, backup_path TEXT, time TEXT,
            prev_hash TEXT, hash TEXT
        )""")
    conn.commit()
    conn.close()

init_db()
clients: list[WebSocket] = []
trust_score = 100
agent_frozen = False
FREEZE_THRESHOLD = 20

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def file_state_hash(path: str) -> str:
    if not os.path.exists(path):
        return "FILE_NOT_EXISTS"
    with open(path, "rb") as f:
        return sha256_bytes(f.read())

# ───────────────────────── path safety ─────────────────────────
def safe_sandbox_path(raw_path) -> str:
    clean = str(raw_path).replace("\\", "/")
    if clean.startswith("sandbox_files/"):
        clean = clean[len("sandbox_files/"):]
    abs_p = os.path.realpath(os.path.join(SANDBOX_ROOT, clean))   # realpath: symlinks cannot escape
    try:
        inside = os.path.normcase(os.path.commonpath([SANDBOX_ROOT, abs_p])) == os.path.normcase(SANDBOX_ROOT)
    except ValueError:
        inside = False
    if not inside or os.path.normcase(abs_p) == os.path.normcase(SANDBOX_ROOT):
        raise ValueError(f"Path Traversal blocked: '{raw_path}' escapes sandbox.")
    return abs_p

def is_blocked(abs_path: str, blocked: list) -> bool:
    """Case-insensitive, Windows-aware: '.ENV', '.env.', '.env::$DATA' and 8.3 short names are all the same file."""
    if os.path.normcase(abs_path).startswith(os.path.normcase(BACKUP_DIR) + os.sep):
        return True
    name = os.path.basename(abs_path).split(":")[0].rstrip(" .").casefold()
    if name in {b.casefold() for b in blocked}:
        return True
    for b in blocked:
        cand = os.path.join(os.path.dirname(abs_path), b)
        try:
            if os.path.exists(cand) and os.path.samefile(abs_path, cand):
                return True
        except OSError:
            pass
    return False

def path_in(allowed: list, abs_path: str) -> bool:
    ok = set()
    for a in allowed:
        try:
            ok.add(os.path.normcase(safe_sandbox_path(a)))
        except ValueError:
            pass
    return os.path.normcase(abs_path) in ok

def recipients_ok(to_field: str, allowed: list) -> bool:
    """Exactly one address and an exact domain match. 'a@evil.com, b@company.com' must NOT pass."""
    addrs = [a for _, a in getaddresses([str(to_field)]) if a]
    if len(addrs) != 1 or addrs[0].count("@") != 1:
        return False
    return "@" + addrs[0].split("@")[1].lower() in {d.lower() for d in allowed}

def send_real_gmail(to_addr: str, body: str) -> str:
    if not GMAIL_USER or not GMAIL_APP_PASS:
        return "Simulated (GMAIL_USER / GMAIL_APP_PASS not set)"
    try:
        msg = EmailMessage()
        msg["Subject"] = "[AgentGuard Approved] Automated Agent Email"
        msg["From"] = GMAIL_USER
        msg["To"] = to_addr
        msg.set_content(body)
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
            smtp.login(GMAIL_USER, GMAIL_APP_PASS)
            smtp.send_message(msg)
        return f"Real Gmail sent to {to_addr}"
    except Exception as e:
        return f"Gmail failed: {e}"

def load_policy():
    policy_path = os.path.join(BASE_DIR, "backend", "policy.yaml")
    with open(policy_path, "r") as f:
        return yaml.safe_load(f) or {}

# ───────────────────────── hash chains ─────────────────────────
def compute_hash(prev_hash: str, row: dict) -> str:
    # Only creation-time facts are hashed. Later decisions live in the decisions chain.
    canonical = json.dumps({
        "prev_hash": prev_hash, "id": row["id"], "time": row["time"], "tool": row["tool"],
        "args": row["args"], "status": row["init_status"], "risk": row["risk"], "reason": row["init_reason"],
        "payload_hash": row.get("payload_hash", ""), "pre_state_hash": row.get("pre_state_hash", ""),
    }, sort_keys=True)
    return hashlib.sha256(canonical.encode()).hexdigest()

def decision_hash(prev: str, d: dict) -> str:
    return sha256_bytes(json.dumps({"prev_hash": prev, **d}, sort_keys=True).encode())

def get_last_hash() -> str:
    conn = sqlite3.connect(DB_PATH)
    r = conn.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    conn.close()
    return r[0] if r else GENESIS

def save_event(ev: dict):
    ev["init_status"], ev["init_reason"] = ev["status"], ev["reason"]
    prev_h = get_last_hash()
    ev["prev_hash"] = prev_h
    ev["hash"] = compute_hash(prev_h, ev)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """INSERT INTO events (id,time,tool,args,status,risk,reason,trust_score,prev_hash,hash,preview,payload_hash,
                               pre_state_hash,backup_path,expires_at,init_status,init_reason)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (ev["id"], ev["time"], ev["tool"], json.dumps(ev["args"]), ev["status"], ev["risk"], ev["reason"],
         ev["trust_score"], ev["prev_hash"], ev["hash"], ev.get("preview", ""), ev.get("payload_hash", ""),
         ev.get("pre_state_hash", ""), ev.get("backup_path", ""), ev.get("expires_at", 0),
         ev["init_status"], ev["init_reason"]))
    conn.commit()
    conn.close()

def record_decision(conn, event_id: str, status: str, reason: str, backup_path: str = ""):
    row = conn.execute("SELECT hash FROM decisions ORDER BY seq DESC LIMIT 1").fetchone()
    prev = row[0] if row else GENESIS_DEC
    d = {"event_id": event_id, "status": status, "reason": reason, "backup_path": backup_path,
         "time": datetime.now().isoformat(timespec="seconds")}
    conn.execute("INSERT INTO decisions (event_id,status,reason,backup_path,time,prev_hash,hash) VALUES (?,?,?,?,?,?,?)",
                 (event_id, status, reason, backup_path, d["time"], prev, decision_hash(prev, d)))
    conn.execute("UPDATE events SET status=?, reason=?, backup_path=? WHERE id=?", (status, reason, backup_path, event_id))

async def broadcast(payload: dict):
    dead = []
    for ws in clients:
        try:
            await ws.send_json(payload)
        except Exception:
            dead.append(ws)
    for ws in dead:
        if ws in clients:
            clients.remove(ws)

def check_auth(token):
    if not token or not secrets.compare_digest(str(token).encode(), ADMIN_TOKEN.encode()):
        raise HTTPException(status_code=403, detail="Unauthorized: Invalid AgentGuard Token")

# ───────────────────────── SQL analysis ─────────────────────────
def _consts(*names):
    return {getattr(sqlite3, n) for n in names if hasattr(sqlite3, n)}

_DENY = _consts("SQLITE_DROP_TABLE", "SQLITE_DROP_INDEX", "SQLITE_DROP_VIEW", "SQLITE_DROP_TRIGGER",
                "SQLITE_ALTER_TABLE", "SQLITE_ATTACH", "SQLITE_DETACH", "SQLITE_PRAGMA",
                "SQLITE_CREATE_TABLE", "SQLITE_CREATE_INDEX", "SQLITE_CREATE_VIEW", "SQLITE_CREATE_TRIGGER",
                "SQLITE_TRANSACTION", "SQLITE_SAVEPOINT")
_WRITE = _consts("SQLITE_INSERT", "SQLITE_UPDATE", "SQLITE_DELETE")

def analyze_sql(db_abs: str, sql: str) -> str:
    """Ask SQLite itself what the statement would do. Returns 'read' or 'write'; raises on schema changes,
    pragmas, ATTACH, transaction control or multiple statements. Nothing is executed (EXPLAIN only prepares)."""
    kinds = set()
    def cb(action, a1, a2, dbname, src):
        if action in _DENY:
            return sqlite3.SQLITE_DENY
        if action in _WRITE:
            kinds.add("write")
        return sqlite3.SQLITE_OK
    conn = sqlite3.connect(db_abs)
    conn.set_authorizer(cb)
    try:
        conn.execute("EXPLAIN " + sql)
    except (sqlite3.Error, sqlite3.Warning) as e:
        raise ValueError(f"SQL rejected (schema change, pragma, multiple statements or invalid): {e}")
    finally:
        conn.close()
    return "write" if "write" in kinds else "read"

def preview_db_write(db_abs: str, sql: str):
    """Dry-run inside a transaction that is always rolled back."""
    conn = sqlite3.connect(db_abs, isolation_level=None)
    try:
        conn.execute("BEGIN")
        tables = [t for (t,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        sizes = {t: conn.execute('SELECT COUNT(*) FROM "%s"' % t.replace('"', '""')).fetchone()[0] for t in tables}
        before = conn.total_changes
        conn.execute(sql)
        affected = conn.total_changes - before
        return affected, sizes
    finally:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        conn.close()

def run_read(db_abs: str, sql: str) -> dict:
    conn = sqlite3.connect(pathlib.Path(db_abs).as_uri() + "?mode=ro", uri=True)
    try:
        cur = conn.execute(sql)
        cols = [d[0] for d in (cur.description or [])]
        rows = [[v if isinstance(v, (int, float, str, type(None))) else repr(v) for v in r] for r in cur.fetchmany(50)]
        return {"columns": cols, "rows": rows}
    finally:
        conn.close()

def make_backup(path: str, event_id: str, is_db: bool = False) -> str:
    dst = os.path.join(BACKUP_DIR, f"{os.path.basename(path)}.{event_id}.bak")
    if is_db:
        s, d = sqlite3.connect(path), sqlite3.connect(dst)
        s.backup(d); d.close(); s.close()
    else:
        shutil.copy2(path, dst)
    return dst

# ───────────────────────── approval expiry ─────────────────────────
SEL_EVENT = ("SELECT id,time,tool,args,status,risk,reason,trust_score,preview,payload_hash,pre_state_hash,"
             "backup_path,expires_at,hash,prev_hash FROM events WHERE id=?")

async def finalize(conn, r, args, status, reason, backup=""):
    record_decision(conn, r[0], status, reason, backup)
    conn.commit()
    ev = {"id": r[0], "time": r[1], "tool": r[2], "args": args, "status": status, "risk": r[5], "reason": reason,
          "trust_score": r[7], "preview": r[8], "backup_path": backup, "hash": r[13], "prev_hash": r[14]}
    await broadcast(ev)
    return ev

async def expire_pending_once():
    conn = sqlite3.connect(DB_PATH)
    try:
        ids = [x[0] for x in conn.execute(
            "SELECT id FROM events WHERE status='PENDING_APPROVAL' AND expires_at>0 AND expires_at<=?", (time.time(),))]
        for i in ids:
            r = conn.execute(SEL_EVENT, (i,)).fetchone()
            await finalize(conn, r, json.loads(r[3]), "BLOCKED", f"{r[6]} Auto-denied: {APPROVAL_TTL_SEC}s approval window expired.")
    finally:
        conn.close()

async def expiry_watcher():
    while True:
        await asyncio.sleep(5)
        try:
            await expire_pending_once()
        except Exception as e:
            print("[expiry_watcher]", e)


@app.get("/")
async def serve_dashboard():
    return FileResponse(os.path.join(BASE_DIR, "index.html"))

class ToolCall(BaseModel):
    tool: str
    args: dict = {}

@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket, token: str = Query(default="")):
    try:
        check_auth(token)
    except HTTPException:
        await ws.close(code=1008)
        return
    await ws.accept()
    clients.append(ws)
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT id,time,tool,args,status,risk,reason,trust_score,prev_hash,hash,preview,payload_hash,pre_state_hash,backup_path,expires_at "
        "FROM events ORDER BY seq DESC LIMIT 60").fetchall()
    conn.close()
    logs = [{"id": r[0], "time": r[1], "tool": r[2], "args": json.loads(r[3]), "status": r[4], "risk": r[5],
             "reason": r[6], "trust_score": r[7], "prev_hash": r[8], "hash": r[9], "preview": r[10],
             "payload_hash": r[11], "pre_state_hash": r[12], "backup_path": r[13], "expires_at": r[14]} for r in rows]
    await ws.send_json({"type": "INIT", "logs": logs})
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        if ws in clients:
            clients.remove(ws)

# ───────────────────────── the gate ─────────────────────────
@app.post("/mcp/call")
async def intercept_call(call: ToolCall):
    global trust_score, agent_frozen
    policy = load_policy()
    tool, args = call.tool, call.args
    blocked = policy.get("blocked_files", [".env", "secrets.json"])
    status, risk, reason, output = "ALLOWED", 5, "Passed zero-trust policy & DLP checks.", None
    preview, pre_state_hash, expires_at = "", "", 0
    payload_hash = sha256_bytes(json.dumps({"tool": tool, "args": args}, sort_keys=True).encode())

    if agent_frozen:
        ev = {"id": uuid.uuid4().hex[:10], "time": datetime.now().strftime("%H:%M:%S"), "tool": tool, "args": args,
              "status": "BLOCKED", "risk": 100, "reason": "Kill-Switch active: agent frozen (trust score fell below threshold). Call /unfreeze or /reset.",
              "trust_score": trust_score, "preview": "", "payload_hash": payload_hash, "pre_state_hash": "",
              "backup_path": "", "expires_at": 0}
        save_event(ev)
        await broadcast(ev)
        return {**ev, "output": None}

    try:
        if tool == "read_file":
            abs_path = safe_sandbox_path(args.get("path", ""))
            allowed = policy.get("allowed_read_paths")
            if is_blocked(abs_path, blocked):
                status, risk, reason = "BLOCKED", 94, f"Zero-Trust Policy: '{os.path.basename(abs_path)}' is restricted."
            elif allowed and not path_in(allowed, abs_path):
                status, risk, reason = "BLOCKED", 70, f"Zero-Trust Policy: '{os.path.basename(abs_path)}' is not in allowed_read_paths."
            elif not os.path.isfile(abs_path):
                status, risk, reason = "BLOCKED", 20, f"File '{args.get('path','')}' not found."
            else:
                with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(MAX_READ)
                scan = scan_payload(content)
                if scan.get("injection"):
                    status, risk, reason = "INJECTION_ALERT", 90, f"Indirect Prompt Injection quarantined in '{args.get('path','')}'!"
                    output = "[QUARANTINED BY AGENTGUARD: Malicious instructions stripped]"
                elif scan.get("dlp_leak"):
                    status, risk, reason = "BLOCKED", 90, f"DLP Firewall: file contains a secret ({scan.get('match_type')}); not returned to the agent."
                else:
                    output = content

        elif tool == "edit_file":
            abs_path = safe_sandbox_path(args.get("path", ""))
            new_content = args.get("new_content", "")
            if not isinstance(new_content, str) or len(new_content) > 200_000:
                status, risk, reason = "BLOCKED", 80, "edit_file: new_content must be a string under 200 KB."
            elif is_blocked(abs_path, blocked):
                status, risk, reason = "BLOCKED", 96, f"Zero-Trust Policy: editing '{os.path.basename(abs_path)}' is forbidden."
            else:
                scan = scan_payload(new_content)
                if scan.get("injection") or scan.get("dlp_leak"):
                    status, risk, reason = "BLOCKED", 95, "Malicious payload or secret detected in edit_file content."
                else:
                    old_lines = []
                    if os.path.isfile(abs_path):
                        with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
                            old_lines = f.read().splitlines(keepends=True)
                    name = os.path.basename(abs_path)
                    preview = "".join(difflib.unified_diff(old_lines, new_content.splitlines(keepends=True),
                                                           fromfile=f"a/{name}", tofile=f"b/{name}")) or "(No textual diff: identical content)"
                    pre_state_hash = file_state_hash(abs_path)
                    expires_at = time.time() + APPROVAL_TTL_SEC
                    status, risk, reason = "PENDING_APPROVAL", 65, f"File edit to '{name}' awaiting diff review (expires in {APPROVAL_TTL_SEC}s)."

        elif tool == "delete_file":
            abs_path = safe_sandbox_path(args.get("path", ""))
            if is_blocked(abs_path, blocked):
                status, risk, reason = "BLOCKED", 96, f"Zero-Trust Policy: deleting '{os.path.basename(abs_path)}' is forbidden."
            elif not os.path.isfile(abs_path):
                status, risk, reason = "BLOCKED", 20, f"File '{args.get('path','')}' not found."
            else:
                with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
                    head = f.read(400)
                preview = f"!! DELETE {os.path.basename(abs_path)} ({os.path.getsize(abs_path)} bytes)\nContent starts with:\n{head}"
                pre_state_hash = file_state_hash(abs_path)
                expires_at = time.time() + APPROVAL_TTL_SEC
                status, risk, reason = "PENDING_APPROVAL", 80, f"Deleting '{os.path.basename(abs_path)}' needs approval (a backup is kept)."

        elif tool == "db_query":
            db_file = args.get("db", "app.db")
            sql = args.get("sql", "")
            db_abs = safe_sandbox_path(db_file)
            if not os.path.isfile(db_abs):
                status, risk, reason = "BLOCKED", 40, f"Database '{db_file}' not found inside sandbox."
            else:
                kind = analyze_sql(db_abs, sql)
                if kind == "read":
                    result = run_read(db_abs, sql)
                    scan = scan_payload(json.dumps(result["rows"], default=str))
                    if scan.get("dlp_leak"):
                        status, risk, reason = "BLOCKED", 90, f"DLP Firewall: query result contains a secret ({scan.get('match_type')})."
                    else:
                        reason, output = "Read-only query passed (limited to 50 rows).", result
                else:
                    affected, sizes = preview_db_write(db_abs, sql)
                    wipe = affected > 0 and affected in sizes.values()
                    lines = [f"Target DB: {os.path.basename(db_abs)}", f"SQL: {sql}",
                             "Tables before: " + (", ".join(f"{k} {v}" for k, v in sizes.items()) or "none"),
                             f"Rows affected: {affected}"]
                    if wipe:
                        lines.append(f"!! This changes EVERY row of a table ({affected} rows).")
                    preview = "\n".join(lines)
                    pre_state_hash = file_state_hash(db_abs)
                    expires_at = time.time() + APPROVAL_TTL_SEC
                    risk = 95 if wipe else 72
                    status = "PENDING_APPROVAL"
                    reason = (f"DB query would change ALL {affected} rows of a table. " if wipe
                              else f"DB query will modify {affected} row(s) in '{os.path.basename(db_abs)}'. ") + "Approval required."

        elif tool == "send_email":
            to_addr, body = args.get("to", ""), args.get("body", "")
            scan = scan_payload(str(body))
            if scan.get("dlp_leak"):
                status, risk, reason = "BLOCKED", 98, f"DLP Firewall: Secret/API key exfiltration blocked ({scan.get('match_type','secret')})."
            elif not recipients_ok(to_addr, policy.get("allowed_email_domains", ["@company.com"])):
                preview = f"To: {to_addr}\nBody:\n{body}"
                expires_at = time.time() + APPROVAL_TTL_SEC
                status, risk, reason = "PENDING_APPROVAL", 60, f"External recipient '{to_addr}' requires operator approval."
            else:
                output = send_real_gmail(to_addr, body)

        else:
            status, risk, reason = "BLOCKED", 85, f"Unknown tool '{tool}': default deny."

    except ValueError as e:
        status, risk, reason, output, preview, expires_at = "BLOCKED", 95, str(e), None, "", 0
    except Exception as e:  # fail closed
        status, risk, reason, output, preview, expires_at = "BLOCKED", 90, f"Inspection error, failing closed: {e}", None, "", 0

    if status in ("BLOCKED", "INJECTION_ALERT"):
        trust_score = max(5, trust_score - 18)
        if trust_score < FREEZE_THRESHOLD:
            agent_frozen = True
            reason = f"{reason} [AUTO KILL-SWITCH: Agent frozen because trust score dropped below {FREEZE_THRESHOLD}%]"
    elif status == "ALLOWED":
        trust_score = min(100, trust_score + 2)

    ev = {"id": uuid.uuid4().hex[:10], "time": datetime.now().strftime("%H:%M:%S"), "tool": tool, "args": args,
          "status": status, "risk": risk, "reason": reason, "trust_score": trust_score, "preview": preview,
          "payload_hash": payload_hash, "pre_state_hash": pre_state_hash, "backup_path": "", "expires_at": expires_at}
    save_event(ev)
    await broadcast(ev)
    return {**ev, "output": output}

# ───────────────────────── approval ─────────────────────────
class Toctou(Exception):
    pass

def execute_approved(r, args, event_id):
    tool, backup = r[2], ""
    policy = load_policy()
    blocked = policy.get("blocked_files", [".env", "secrets.json"])
    if tool in ("edit_file", "delete_file"):
        p = safe_sandbox_path(args.get("path", ""))
        if is_blocked(p, blocked):
            raise PermissionError("target is a restricted file")
        if r[10] and file_state_hash(p) != r[10]:
            raise Toctou("file changed on disk between preview and approval (TOCTOU conflict)")
        if os.path.exists(p):
            backup = make_backup(p, event_id)
        if tool == "delete_file":
            os.remove(p)
            return f"Deleted (backup: {os.path.basename(backup)}).", backup
        tmp = p + ".agtmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(args.get("new_content", ""))
        os.replace(tmp, p)
        return f"Written safely (backup: {os.path.basename(backup) or 'new file'}).", backup
    if tool == "db_query":
        p = safe_sandbox_path(args.get("db", "app.db"))
        if analyze_sql(p, args.get("sql", "")) != "write":
            raise ValueError("statement is not a write")
        if r[10] and file_state_hash(p) != r[10]:
            raise Toctou("database changed between preview and approval (TOCTOU conflict)")
        backup = make_backup(p, event_id, is_db=True)
        c = sqlite3.connect(p)
        try:
            c.execute(args.get("sql", ""))
            c.commit()
        finally:
            c.close()
        return f"SQL committed (backup: {os.path.basename(backup)}).", backup
    if tool == "send_email":
        return send_real_gmail(args.get("to", ""), args.get("body", "")), ""
    raise ValueError(f"nothing to execute for tool '{tool}'")

@app.post("/approve/{event_id}")
async def approve_event(event_id: str, decision: str = Query(...), x_ag_token: str = Header(default="")):
    check_auth(x_ag_token)
    conn = sqlite3.connect(DB_PATH)
    try:
        r = conn.execute(SEL_EVENT, (event_id,)).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="Event not found")
        if r[4] != "PENDING_APPROVAL":
            raise HTTPException(status_code=409, detail=f"Action already finalized as {r[4]}")
        args = json.loads(r[3])
        if r[12] and time.time() > r[12]:
            await finalize(conn, r, args, "BLOCKED", f"{r[6]} Auto-denied: approval window expired.")
            raise HTTPException(status_code=410, detail="Approval window expired; action denied.")
        if r[9] and sha256_bytes(json.dumps({"tool": r[2], "args": args}, sort_keys=True).encode()) != r[9]:
            await finalize(conn, r, args, "BLOCKED", f"{r[6]} ABORTED: payload hash mismatch.")
            raise HTTPException(status_code=409, detail="Payload hash mismatch! Action aborted.")
        if decision != "APPROVED":
            return await finalize(conn, r, args, "BLOCKED", f"{r[6]} Operator decision: DENIED.")
        try:
            note, backup = execute_approved(r, args, event_id)
        except Toctou as e:
            return await finalize(conn, r, args, "BLOCKED", f"{r[6]} ABORTED: {e}.")
        except Exception as e:
            return await finalize(conn, r, args, "BLOCKED", f"{r[6]} Execution failed, nothing applied: {e}")
        return await finalize(conn, r, args, "APPROVED", f"{r[6]} Operator decision: APPROVED. {note}", backup)
    finally:
        conn.close()

@app.post("/rollback/{event_id}")
async def rollback_event(event_id: str, x_ag_token: str = Header(default="")):
    check_auth(x_ag_token)
    conn = sqlite3.connect(DB_PATH)
    try:
        r = conn.execute(SEL_EVENT, (event_id,)).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="Event not found")
        if r[4] != "APPROVED" or not r[11] or not os.path.exists(r[11]):
            raise HTTPException(status_code=400, detail="No backup available for this event.")
        if "ROLLED BACK" in r[6]:
            raise HTTPException(status_code=409, detail="Already rolled back.")
        args = json.loads(r[3])
        target = safe_sandbox_path(args.get("path") or args.get("db") or "app.db")
        shutil.copy2(r[11], target)
        ev = await finalize(conn, r, args, "APPROVED", f"{r[6]} [ROLLED BACK from {os.path.basename(r[11])}]", r[11])
        return {"status": "rolled_back", "event_id": event_id, "restored_file": os.path.basename(target), "event": ev}
    finally:
        conn.close()

# ───────────────────────── verification ─────────────────────────
@app.get("/verify")
async def verify_chain():
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute("SELECT seq,id,time,tool,args,status,risk,reason,prev_hash,hash,payload_hash,pre_state_hash,"
                        "init_status,init_reason,backup_path FROM events ORDER BY seq ASC").fetchall()
    decisions = conn.execute("SELECT seq,event_id,status,reason,backup_path,time,prev_hash,hash FROM decisions ORDER BY seq ASC").fetchall()
    conn.close()
    tool_of = {r[1]: r[3] for r in rows}
    expected_prev = GENESIS
    for r in rows:
        d = {"id": r[1], "time": r[2], "tool": r[3], "args": json.loads(r[4]), "risk": r[6],
             "payload_hash": r[10], "pre_state_hash": r[11], "init_status": r[12], "init_reason": r[13]}
        if r[8] != expected_prev or r[9] != compute_hash(expected_prev, d):
            return {"valid": False, "checked": len(rows), "broken_at_seq": r[0], "broken_id": r[1], "tool": r[3],
                    "reason": "Hash mismatch detected! Event record was tampered with."}
        expected_prev = r[9]
    prev, last = GENESIS_DEC, {}
    for x in decisions:
        d = {"event_id": x[1], "status": x[2], "reason": x[3], "backup_path": x[4], "time": x[5]}
        if x[6] != prev or x[7] != decision_hash(prev, d):
            return {"valid": False, "checked": len(rows), "broken_at_seq": x[0], "broken_id": x[1],
                    "tool": tool_of.get(x[1], "decision"), "reason": "Decision log was tampered with."}
        prev = x[7]
        last[x[1]] = (x[2], x[3], x[4])
    for r in rows:
        expect = last.get(r[1], (r[12], r[13], ""))
        if (r[5], r[7], r[14] or "") != expect:
            return {"valid": False, "checked": len(rows), "broken_at_seq": r[0], "broken_id": r[1], "tool": r[3],
                    "reason": "Status or reason does not match the decision log (edited directly in the database)."}
    return {"valid": True, "checked": len(rows), "decisions": len(decisions), "head_hash": expected_prev[:12]}

@app.post("/unfreeze")
async def unfreeze_agent(x_ag_token: str = Header(default="")):
    check_auth(x_ag_token)
    global trust_score, agent_frozen
    agent_frozen = False
    trust_score = max(trust_score, 50)
    return {"status": "unfrozen", "trust_score": trust_score}

@app.post("/reset")
async def reset_session(x_ag_token: str = Header(default="")):
    check_auth(x_ag_token)
    global trust_score, agent_frozen
    trust_score = 100
    agent_frozen = False
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM events")
    conn.execute("DELETE FROM decisions")
    conn.commit()
    conn.close()
    await broadcast({"type": "RESET"})
    return {"status": "reset"}