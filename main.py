import os
import hmac
import json
import uuid
import base64
import shutil
import hashlib
import secrets
import sqlite3
from datetime import datetime, timedelta
from typing import Optional
from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Depends, Header, Query
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(
    title="ECU Customer Service Management System (CSMS)",
    description="System Analysis & Design [INF 2101] - Egyptian Chinese University (v2.0)",
    version="2.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Use /tmp on Vercel (read-only filesystem except /tmp), local directory otherwise
IS_VERCEL = os.environ.get("VERCEL") == "1"
ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = "/tmp/ecu_csms" if IS_VERCEL else ROOT_DIR
DB_PATH = os.path.join(BASE_DIR, "csms.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
STATIC_DIR = os.path.join(ROOT_DIR, "static")

# Secret key for stateless HMAC-SHA256 bearer tokens (set CSMS_SECRET_KEY in production env)
SECRET_KEY = os.environ.get("CSMS_SECRET_KEY", "ECU_CSMS_INF2101_DEV_SECRET_2026_CHANGE_IN_PROD").encode("utf-8")
TOKEN_TTL_HOURS = 12

ALLOWED_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".doc", ".docx"}
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB

TYPE_TO_OFFICE = {
    "Certificate": "Registrar",
    "Fees": "Finance",
    "Exams": "Exams",
    "IT": "IT",
    "Advising": "Academic Advising",
    "Complaint": "Student Affairs",
}

VALID_OFFICES = list(TYPE_TO_OFFICE.values())
VALID_ROLES = {"student", "staff", "supervisor", "admin"}
VALID_STATUSES = {"Open", "In Progress", "Waiting for Student", "Escalated", "Closed"}

os.makedirs(BASE_DIR, exist_ok=True)
os.makedirs(UPLOAD_DIR, exist_ok=True)


# --- Security Helpers: Per-User Salted PBKDF2-SHA256 & Signed Bearer Tokens ---
def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt_hex = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_hex.encode("utf-8"), 100_000)
    return f"pbkdf2_sha256${salt_hex}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    if stored_hash.startswith("pbkdf2_sha256$"):
        parts = stored_hash.split("$")
        if len(parts) != 3:
            return False
        _, salt_hex, expected_hex = parts
        candidate = hash_password(password, salt_hex).split("$")[2]
        return hmac.compare_digest(candidate, expected_hex)
    # Legacy fallback for old v1 DB hashes
    legacy = hashlib.sha256(f"ECU_CSMS_2026_SALT:{password}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy, stored_hash)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def create_access_token(user_dict: dict) -> str:
    payload = {
        "sub": user_dict["id"],
        "role": user_dict["role"],
        "office": user_dict.get("office"),
        "email": user_dict.get("email"),
        "exp": int((datetime.utcnow() + timedelta(hours=TOKEN_TTL_HOURS)).timestamp()),
    }
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(SECRET_KEY, payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict:
    try:
        payload_b64, sig_b64 = token.split(".", 1)
    except ValueError:
        raise HTTPException(status_code=401, detail="Malformed authentication token.")
    expected_sig = _b64url_encode(hmac.new(SECRET_KEY, payload_b64.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise HTTPException(status_code=401, detail="Invalid authentication token signature.")
    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid token payload.")
    if payload.get("exp", 0) < int(datetime.utcnow().timestamp()):
        raise HTTPException(status_code=401, detail="Session expired. Please log in again.")
    return payload


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_current_user(
    authorization: Optional[str] = Header(default=None),
    token: Optional[str] = Query(default=None)
) -> dict:
    raw_token = None
    if authorization and authorization.lower().startswith("bearer "):
        raw_token = authorization.split(" ", 1)[1].strip()
    elif token:
        raw_token = token.strip()
    if not raw_token:
        raise HTTPException(status_code=401, detail="Authentication token required.")

    payload = decode_access_token(raw_token)
    conn = get_db()
    user = conn.execute(
        "SELECT id, name, email, role, office, faculty, active FROM users WHERE id = ?",
        (payload["sub"],)
    ).fetchone()
    conn.close()
    if not user or user["active"] == 0:
        raise HTTPException(status_code=401, detail="Account inactive or not found.")
    return dict(user)


def require_roles(*allowed_roles: str):
    def checker(user: dict = Depends(get_current_user)):
        if user["role"] not in allowed_roles:
            raise HTTPException(status_code=403, detail="Insufficient permissions for this action.")
        return user
    return checker


def log_audit(conn, actor_id: str, actor_name: str, action: str, target_id: str, details: str):
    now = datetime.now().isoformat(timespec="seconds")
    conn.execute(
        "INSERT INTO audit_logs (timestamp, actor_id, actor_name, action, target_id, details) VALUES (?, ?, ?, ?, ?, ?)",
        (now, actor_id, actor_name, action, target_id, details)
    )


def send_notification(conn, recipient: str, channel: str, subject: str, message: str):
    now = datetime.now().isoformat(timespec="seconds")
    conn.execute(
        "INSERT INTO notifications (timestamp, recipient, channel, subject, message) VALUES (?, ?, ?, ?, ?)",
        (now, recipient, channel, subject, message)
    )


def generate_next_ticket_id(conn) -> str:
    rows = conn.execute("SELECT ticket_id FROM requests").fetchall()
    max_num = 1000
    year = datetime.now().year
    for r in rows:
        parts = r["ticket_id"].split("-")
        if len(parts) == 3 and parts[2].isdigit():
            max_num = max(max_num, int(parts[2]))
    return f"CSMS-{year}-{max_num + 1}"


def init_db():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('student', 'staff', 'supervisor', 'admin')),
        office TEXT,
        faculty TEXT,
        active INTEGER NOT NULL DEFAULT 1
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS offices_sla (
        office TEXT PRIMARY KEY,
        sla_hours INTEGER NOT NULL CHECK(sla_hours >= 1)
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS requests (
        ticket_id TEXT PRIMARY KEY,
        student_id TEXT NOT NULL,
        student_name TEXT NOT NULL,
        type TEXT NOT NULL,
        description TEXT NOT NULL,
        attachment_name TEXT,
        attachment_path TEXT,
        attachment_type TEXT,
        office TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Open',
        created_at TEXT NOT NULL,
        deadline TEXT NOT NULL,
        closed_at TEXT,
        escalated INTEGER NOT NULL DEFAULT 0,
        escalation_decision TEXT,
        FOREIGN KEY(student_id) REFERENCES users(id)
    )
    """)

    # Safe schema migration for existing v1 SQLite databases
    req_cols = [r["name"] for r in cur.execute("PRAGMA table_info(requests)").fetchall()]
    if "closed_at" not in req_cols:
        cur.execute("ALTER TABLE requests ADD COLUMN closed_at TEXT")

    cur.execute("""
    CREATE TABLE IF NOT EXISTS request_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        note TEXT,
        FOREIGN KEY(ticket_id) REFERENCES requests(ticket_id)
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS feedback (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id TEXT UNIQUE NOT NULL,
        student_id TEXT NOT NULL,
        rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
        comment TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY(ticket_id) REFERENCES requests(ticket_id)
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        actor_name TEXT NOT NULL,
        action TEXT NOT NULL,
        target_id TEXT NOT NULL,
        details TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        recipient TEXT NOT NULL,
        channel TEXT NOT NULL,
        subject TEXT NOT NULL,
        message TEXT NOT NULL
    )
    """)

    sla_defaults = [
        ("Registrar", 48),
        ("Finance", 24),
        ("Exams", 72),
        ("IT", 12),
        ("Student Affairs", 24),
        ("Academic Advising", 48),
    ]
    for office, hrs in sla_defaults:
        cur.execute("INSERT OR IGNORE INTO offices_sla (office, sla_hours) VALUES (?, ?)", (office, hrs))

    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        seed_users = [
            ("692500772", "Abdelsalam Sayed Abdelsalam", "692500772@ecu.edu.eg", hash_password("1234"), "student", None, "Faculty of Computers & Information Systems", 1),
            ("692501049", "Fares Fawzy", "692501049@ecu.edu.eg", hash_password("1234"), "student", None, "Faculty of Computers & Information Systems", 1),
            ("692600405", "Kirellos Yohanna", "692600405@ecu.edu.eg", hash_password("1234"), "student", None, "Faculty of Computers & Information Systems", 1),
            ("STF-01", "Mona Mahmoud (Registrar)", "registrar@ecu.edu.eg", hash_password("1234"), "staff", "Registrar", None, 1),
            ("STF-02", "Ahmed Adel (Finance)", "finance@ecu.edu.eg", hash_password("1234"), "staff", "Finance", None, 1),
            ("STF-03", "Sara Nabil (Exams Control)", "exams@ecu.edu.eg", hash_password("1234"), "staff", "Exams", None, 1),
            ("STF-04", "Omar Tarek (IT Support)", "it@ecu.edu.eg", hash_password("1234"), "staff", "IT", None, 1),
            ("STF-05", "Heba Samy (Student Affairs)", "affairs@ecu.edu.eg", hash_password("1234"), "staff", "Student Affairs", None, 1),
            ("STF-06", "Dr. Karim Youssef (Advising)", "advising@ecu.edu.eg", hash_password("1234"), "staff", "Academic Advising", None, 1),
            ("SUP-01", "Dr. Haytham (Supervisor)", "supervisor@ecu.edu.eg", hash_password("1234"), "supervisor", None, None, 1),
            ("ADM-01", "Mohamed Mostafa (System Admin)", "admin@ecu.edu.eg", hash_password("1234"), "admin", None, None, 1),
        ]
        cur.executemany(
            "INSERT INTO users (id, name, email, password_hash, role, office, faculty, active) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            seed_users
        )

        now = datetime.now()
        t1_created = (now - timedelta(hours=30)).isoformat(timespec="seconds")
        t1_deadline = (now + timedelta(hours=18)).isoformat(timespec="seconds")
        cur.execute("""
            INSERT INTO requests (ticket_id, student_id, student_name, type, description, office, status, created_at, deadline, closed_at, escalated)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0)
        """, (
            "CSMS-2026-1001", "692500772", "Abdelsalam Sayed Abdelsalam",
            "Certificate", "Requesting an official enrollment certificate stamped for military postponement.",
            "Registrar", "In Progress", t1_created, t1_deadline
        ))
        cur.execute(
            "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
            ("CSMS-2026-1001", t1_created, "System (UC-01)", "Ticket Created & Routed", "Verified via SIS (UC-09). Routed to Registrar.")
        )
        cur.execute(
            "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
            ("CSMS-2026-1001", (now - timedelta(hours=12)).isoformat(timespec="seconds"), "Mona Mahmoud (Registrar)", "Status -> In Progress", "Student record verified; certificate is being printed and stamped.")
        )

        t2_created = (now - timedelta(hours=40)).isoformat(timespec="seconds")
        t2_deadline = (now - timedelta(hours=10)).isoformat(timespec="seconds")
        cur.execute("""
            INSERT INTO requests (ticket_id, student_id, student_name, type, description, office, status, created_at, deadline, closed_at, escalated)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0)
        """, (
            "CSMS-2026-1002", "692501049", "Fares Fawzy",
            "Fees", "Installment receipt paid via bank transfer is not reflected on my student portal balance.",
            "Finance", "Open", t2_created, t2_deadline
        ))
        cur.execute(
            "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
            ("CSMS-2026-1002", t2_created, "System (UC-01)", "Ticket Created & Routed", "Verified via SIS (UC-09). Routed to Finance.")
        )

        t3_created = (now - timedelta(days=4)).isoformat(timespec="seconds")
        t3_deadline = (now - timedelta(days=3)).isoformat(timespec="seconds")
        t3_closed = (now - timedelta(days=3, hours=18)).isoformat(timespec="seconds")
        cur.execute("""
            INSERT INTO requests (ticket_id, student_id, student_name, type, description, office, status, created_at, deadline, closed_at, escalated)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
        """, (
            "CSMS-2026-1003", "692500772", "Abdelsalam Sayed Abdelsalam",
            "IT", "University Microsoft 365 email password reset needed before INF 2101 quiz.",
            "IT", "Closed", t3_created, t3_deadline, t3_closed
        ))
        cur.execute(
            "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
            ("CSMS-2026-1003", t3_created, "System (UC-01)", "Ticket Created & Routed", "Routed to IT Support.")
        )
        cur.execute(
            "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
            ("CSMS-2026-1003", t3_closed, "Omar Tarek (IT Support)", "Status -> Closed", "Temporary password sent to registered phone number.")
        )
        cur.execute(
            "INSERT INTO feedback (ticket_id, student_id, rating, comment, created_at) VALUES (?, ?, ?, ?, ?)",
            ("CSMS-2026-1003", "692500772", 5, "Very fast response from IT support!", (now - timedelta(days=3, hours=16)).isoformat(timespec="seconds"))
        )

        # Seed targeted notifications matching roles
        send_notification(conn, "692500772@ecu.edu.eg", "Email & SMS (UC-08)", "Ticket CSMS-2026-1001 Updated", "Your Certificate request is now In Progress at Registrar.")
        send_notification(conn, "692500772@ecu.edu.eg", "Email & SMS (UC-08)", "Ticket CSMS-2026-1003 Closed", "Your IT request has been closed. You can now rate the service.")
        send_notification(conn, "692501049@ecu.edu.eg", "Email & SMS (UC-08)", "Ticket CSMS-2026-1002 Created", "Your Fees request has been routed to Finance.")

        log_audit(conn, "SYSTEM", "System Initializer", "INIT_DB", "CSMS", "Initialized v2.0 SQLite D1, D2, D3 tables with PBKDF2-SHA256 salted hashes.")

    conn.commit()
    conn.close()


init_db()


# --- Pydantic Models ---
class LoginPayload(BaseModel):
    identifier: str
    password: str


class StaffUpdatePayload(BaseModel):
    status: str
    note: str
    transfer_office: Optional[str] = None


class SupervisorDecisionPayload(BaseModel):
    decision: str
    reassign_office: Optional[str] = None


class FeedbackPayload(BaseModel):
    rating: int
    comment: Optional[str] = ""


class CreateUserPayload(BaseModel):
    id: str
    name: str
    email: str
    password: str
    role: str
    office: Optional[str] = None
    faculty: Optional[str] = "Faculty of Computers & Information Systems"


class EditUserPayload(BaseModel):
    name: str
    email: str
    role: str
    office: Optional[str] = None
    faculty: Optional[str] = None
    new_password: Optional[str] = None


class UpdateSLAPayload(BaseModel):
    sla_hours: int


def serialize_request(conn, row):
    req = dict(row)
    hist = conn.execute(
        "SELECT timestamp, actor, action, note FROM request_history WHERE ticket_id = ? ORDER BY id ASC",
        (req["ticket_id"],)
    ).fetchall()
    req["history"] = [dict(h) for h in hist]
    fb = conn.execute(
        "SELECT rating, comment, created_at FROM feedback WHERE ticket_id = ?",
        (req["ticket_id"],)
    ).fetchone()
    req["feedback"] = dict(fb) if fb else None
    req["is_overdue"] = (req["status"] != "Closed") and (datetime.fromisoformat(req["deadline"]) < datetime.now())
    if req.get("closed_at"):
        delta_h = (datetime.fromisoformat(req["closed_at"]) - datetime.fromisoformat(req["created_at"])).total_seconds() / 3600.0
        req["resolution_hours"] = round(max(delta_h, 0.0), 2)
    else:
        req["resolution_hours"] = None
    return req


def run_deadline_check_internal(conn) -> list:
    now = datetime.now()
    now_iso = now.isoformat(timespec="seconds")
    open_reqs = conn.execute("SELECT * FROM requests WHERE status != 'Closed' AND escalated = 0").fetchall()
    escalated_ids = []
    for r in open_reqs:
        if datetime.fromisoformat(r["deadline"]) < now:
            conn.execute("UPDATE requests SET status = 'Escalated', escalated = 1 WHERE ticket_id = ?", (r["ticket_id"],))
            conn.execute(
                "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
                (r["ticket_id"], now_iso, "Time Actor (UC-04)", "Auto-Escalated (SLA Passed)", f"Deadline ({r['deadline']}) exceeded. Escalated to Supervisor.")
            )
            send_notification(
                conn, "supervisor@ecu.edu.eg", "Supervisor Alert (UC-08)",
                f"SLA Breach: {r['ticket_id']}",
                f"Ticket {r['ticket_id']} in {r['office']} passed its deadline and was escalated."
            )
            log_audit(conn, "TIME_ACTOR", "Automated Scheduler", "ESCALATE_REQUEST", r["ticket_id"], "Exceeded SLA deadline")
            escalated_ids.append(r["ticket_id"])
    return escalated_ids


# --- Routes ---
@app.get("/", response_class=HTMLResponse)
def serve_home():
    candidates = [
        os.path.join(STATIC_DIR, "index.html"),
        os.path.join(ROOT_DIR, "index.html"),
    ]
    for path in candidates:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return f.read()
    raise HTTPException(status_code=404, detail="index.html not found.")


@app.post("/api/login")
def login(payload: LoginPayload):
    conn = get_db()
    ident = payload.identifier.strip().lower()
    user = conn.execute(
        "SELECT * FROM users WHERE LOWER(id) = ? OR LOWER(email) = ?",
        (ident, ident)
    ).fetchone()

    if not user or not verify_password(payload.password, user["password_hash"]):
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid ID/Email or Password.")
    if user["active"] == 0:
        conn.close()
        raise HTTPException(status_code=403, detail="This account has been disabled by the System Administrator.")

    user_dict = {k: user[k] for k in user.keys() if k != "password_hash"}
    token = create_access_token(user_dict)
    log_audit(conn, user["id"], user["name"], "LOGIN", user["id"], f"Authenticated as {user['role']} (Bearer Token)")
    conn.commit()
    conn.close()
    return {"token": token, "user": user_dict}


@app.get("/api/me")
def get_me(user: dict = Depends(get_current_user)):
    return {"user": user}


# UC-09: Verify Student Data against SIS
@app.get("/api/sis/verify/{student_id}")
def verify_student_sis(student_id: str, user: dict = Depends(get_current_user)):
    if user["role"] == "student" and user["id"] != student_id.strip():
        raise HTTPException(status_code=403, detail="Students can only verify their own SIS record.")
    conn = get_db()
    student = conn.execute(
        "SELECT id, name, email, faculty, active FROM users WHERE id = ? AND role = 'student'",
        (student_id.strip(),)
    ).fetchone()
    conn.close()
    if not student or student["active"] == 0:
        raise HTTPException(status_code=404, detail="Student ID not found or inactive in ECU Student Information System (SIS).")
    return {"verified": True, "student": dict(student)}


# UC-01: Submit Request (Authenticated Student Only, with validated file upload)
@app.post("/api/requests")
async def create_request(
    type: str = Form(...),
    description: str = Form(...),
    attachment: Optional[UploadFile] = File(None),
    user: dict = Depends(require_roles("student"))
):
    conn = get_db()
    # Step 1.1: Verify student via SIS (UC-09)
    student = conn.execute(
        "SELECT * FROM users WHERE id = ? AND role = 'student' AND active = 1",
        (user["id"],)
    ).fetchone()
    if not student:
        conn.close()
        raise HTTPException(status_code=400, detail="UC-09 Verification Failed: Student record invalid.")

    # Step 1.2: Validate Request
    if type not in TYPE_TO_OFFICE or not description.strip():
        conn.close()
        raise HTTPException(status_code=400, detail="Valid request type and description are required.")

    # Step 1.3: Route Request & Attach SLA Deadline
    office = TYPE_TO_OFFICE[type]
    sla_row = conn.execute("SELECT sla_hours FROM offices_sla WHERE office = ?", (office,)).fetchone()
    sla_hours = sla_row["sla_hours"] if sla_row else 48

    now = datetime.now()
    created_at = now.isoformat(timespec="seconds")
    deadline = (now + timedelta(hours=sla_hours)).isoformat(timespec="seconds")

    # Step 1.4: Generate Unique Ticket Number & Save Validated File
    ticket_id = generate_next_ticket_id(conn)

    att_name = None
    att_path = None
    att_type = None
    if attachment and attachment.filename:
        safe_ext = os.path.splitext(attachment.filename)[1].lower()
        if safe_ext not in ALLOWED_EXTENSIONS:
            conn.close()
            raise HTTPException(status_code=400, detail=f"Unsupported file type ({safe_ext}). Allowed: PDF, PNG, JPG, DOC, DOCX.")
        contents = await attachment.read()
        if len(contents) > MAX_UPLOAD_BYTES:
            conn.close()
            raise HTTPException(status_code=400, detail="Attachment exceeds maximum allowed size (5 MB).")
        stored_filename = f"{ticket_id}_{uuid.uuid4().hex[:8]}{safe_ext}"
        full_path = os.path.join(UPLOAD_DIR, stored_filename)
        with open(full_path, "wb") as f:
            f.write(contents)
        att_name = os.path.basename(attachment.filename)
        att_path = stored_filename
        att_type = attachment.content_type

    conn.execute("""
        INSERT INTO requests (ticket_id, student_id, student_name, type, description, attachment_name, attachment_path, attachment_type, office, status, created_at, deadline, closed_at, escalated)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, NULL, 0)
    """, (ticket_id, student["id"], student["name"], type, description.strip(), att_name, att_path, att_type, office, created_at, deadline))

    conn.execute(
        "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
        (ticket_id, created_at, "System (UC-01)", "Ticket Created & Auto-Routed", f"Verified via SIS (UC-09). Routed to {office} (SLA: {sla_hours}h).")
    )

    send_notification(
        conn, student["email"], "Email & SMS (UC-08)",
        f"Ticket {ticket_id} Created",
        f"Your {type} request has been routed to {office}. Deadline: {deadline}."
    )
    log_audit(conn, student["id"], student["name"], "CREATE_REQUEST", ticket_id, f"Submitted {type} request to {office}")

    conn.commit()
    row = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
    result = serialize_request(conn, row)
    conn.close()
    return {"request": result}


# Download / Preview real attached file (with RBAC)
@app.get("/api/requests/{ticket_id}/attachment")
def get_attachment(ticket_id: str, user: dict = Depends(get_current_user)):
    conn = get_db()
    row = conn.execute("SELECT student_id, office, attachment_name, attachment_path, attachment_type FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
    conn.close()
    if not row or not row["attachment_path"]:
        raise HTTPException(status_code=404, detail="No attachment found for this ticket.")

    if user["role"] == "student" and row["student_id"] != user["id"]:
        raise HTTPException(status_code=403, detail="Access denied to this attachment.")
    if user["role"] == "staff" and row["office"] != user["office"]:
        raise HTTPException(status_code=403, detail="Attachment belongs to another office.")

    safe_name = os.path.basename(row["attachment_path"])
    full_path = os.path.join(UPLOAD_DIR, safe_name)
    if not os.path.exists(full_path):
        raise HTTPException(status_code=404, detail="Attachment file missing on server.")
    return FileResponse(path=full_path, filename=row["attachment_name"], media_type=row["attachment_type"] or "application/octet-stream")


# List Requests enforced server-side by authenticated user's role (NFR 3.1 & 3.2)
@app.get("/api/requests")
def list_requests(user: dict = Depends(get_current_user)):
    conn = get_db()
    if user["role"] == "student":
        rows = conn.execute("SELECT * FROM requests WHERE student_id = ? ORDER BY created_at DESC", (user["id"],)).fetchall()
    elif user["role"] == "staff":
        rows = conn.execute("SELECT * FROM requests WHERE office = ? ORDER BY created_at DESC", (user["office"],)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM requests ORDER BY created_at DESC").fetchall()

    results = [serialize_request(conn, r) for r in rows]
    conn.close()
    return {"requests": results}


# UC-03: Office Staff Process / Update / Transfer / Close Request
@app.patch("/api/requests/{ticket_id}/process")
def process_request(ticket_id: str, payload: StaffUpdatePayload, user: dict = Depends(require_roles("staff", "supervisor", "admin"))):
    if payload.status not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail="Invalid request status.")
    if payload.transfer_office and payload.transfer_office not in VALID_OFFICES:
        raise HTTPException(status_code=400, detail="Invalid target office.")

    conn = get_db()
    req = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
    if not req:
        conn.close()
        raise HTTPException(status_code=404, detail="Ticket not found.")
    if user["role"] == "staff" and req["office"] != user["office"]:
        conn.close()
        raise HTTPException(status_code=403, detail="You can only process tickets assigned to your office.")

    now_iso = datetime.now().isoformat(timespec="seconds")
    new_office = payload.transfer_office if payload.transfer_office else req["office"]
    action_label = f"Transferred to {new_office}" if payload.transfer_office and payload.transfer_office != req["office"] else f"Status -> {payload.status}"
    closed_at = now_iso if payload.status == "Closed" else req["closed_at"]
    escalated_flag = 0 if payload.status == "Closed" else req["escalated"]

    conn.execute(
        "UPDATE requests SET status = ?, office = ?, closed_at = ?, escalated = ? WHERE ticket_id = ?",
        (payload.status, new_office, closed_at, escalated_flag, ticket_id)
    )
    conn.execute(
        "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
        (ticket_id, now_iso, user["name"], action_label, payload.note.strip() or "Updated by office staff.")
    )

    student = conn.execute("SELECT email FROM users WHERE id = ?", (req["student_id"],)).fetchone()
    if student:
        send_notification(
            conn, student["email"], "Email & SMS (UC-08)",
            f"Update on Ticket {ticket_id}",
            f"Status changed to {payload.status} by {user['name']}. Note: {payload.note.strip()}"
        )

    log_audit(conn, user["id"], user["name"], "PROCESS_REQUEST", ticket_id, f"{action_label}: {payload.note.strip()}")
    conn.commit()
    updated = serialize_request(conn, conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone())
    conn.close()
    return {"request": updated}


# UC-04: Escalate Late Requests (Temporal Event / Time Actor)
@app.post("/api/escalations/run")
def run_deadline_check(user: dict = Depends(require_roles("supervisor", "admin", "staff"))):
    conn = get_db()
    escalated_ids = run_deadline_check_internal(conn)
    conn.commit()
    conn.close()
    return {"escalated_count": len(escalated_ids), "escalated_tickets": escalated_ids}


# Simulate a ticket passing its deadline for live demo purposes
@app.post("/api/requests/{ticket_id}/simulate-overdue")
def simulate_overdue(ticket_id: str, user: dict = Depends(require_roles("supervisor", "admin", "staff"))):
    conn = get_db()
    req = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
    if not req:
        conn.close()
        raise HTTPException(status_code=404, detail="Ticket not found.")
    if user["role"] == "staff" and req["office"] != user["office"]:
        conn.close()
        raise HTTPException(status_code=403, detail="Unauthorized for another office's ticket.")
    past_deadline = (datetime.now() - timedelta(hours=2)).isoformat(timespec="seconds")
    conn.execute("UPDATE requests SET deadline = ?, escalated = 0 WHERE ticket_id = ?", (past_deadline, ticket_id))
    escalated_ids = run_deadline_check_internal(conn)
    conn.commit()
    conn.close()
    return {"escalated_count": len(escalated_ids), "escalated_tickets": escalated_ids}


# UC-04: Supervisor Escalation Decision
@app.post("/api/requests/{ticket_id}/supervisor-decision")
def supervisor_decision(ticket_id: str, payload: SupervisorDecisionPayload, user: dict = Depends(require_roles("supervisor", "admin"))):
    if not payload.decision.strip():
        raise HTTPException(status_code=400, detail="Decision text is required.")
    if payload.reassign_office and payload.reassign_office not in VALID_OFFICES:
        raise HTTPException(status_code=400, detail="Invalid target office.")

    conn = get_db()
    req = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
    if not req:
        conn.close()
        raise HTTPException(status_code=404, detail="Ticket not found.")

    now_iso = datetime.now().isoformat(timespec="seconds")
    new_deadline = (datetime.now() + timedelta(hours=24)).isoformat(timespec="seconds")
    target_office = payload.reassign_office if payload.reassign_office else req["office"]

    conn.execute(
        "UPDATE requests SET status = 'In Progress', escalated = 0, office = ?, deadline = ?, escalation_decision = ? WHERE ticket_id = ?",
        (target_office, new_deadline, payload.decision.strip(), ticket_id)
    )
    conn.execute(
        "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
        (ticket_id, now_iso, user["name"], "Supervisor Decision Recorded", f"Decision: {payload.decision.strip()} (Assigned to {target_office}, +24h extension).")
    )
    student = conn.execute("SELECT email FROM users WHERE id = ?", (req["student_id"],)).fetchone()
    if student:
        send_notification(
            conn, student["email"], "Email & SMS (UC-08)",
            f"Supervisor Decision on {ticket_id}",
            f"Escalated ticket reassigned/followed up at {target_office}. Decision: {payload.decision.strip()}"
        )
    log_audit(conn, user["id"], user["name"], "SUPERVISOR_DECISION", ticket_id, payload.decision.strip())
    conn.commit()
    updated = serialize_request(conn, conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone())
    conn.close()
    return {"request": updated}


# UC-05: Rate Service (FR-05 compliant: single rating per closed ticket, no overwrite)
@app.post("/api/requests/{ticket_id}/rate")
def rate_service(ticket_id: str, payload: FeedbackPayload, user: dict = Depends(require_roles("student"))):
    conn = get_db()
    req = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
    if not req:
        conn.close()
        raise HTTPException(status_code=404, detail="Ticket not found.")
    if req["student_id"] != user["id"]:
        conn.close()
        raise HTTPException(status_code=403, detail="You can only rate your own requests.")
    if req["status"] != "Closed":
        conn.close()
        raise HTTPException(status_code=400, detail="Only closed requests can be rated.")
    if not (1 <= payload.rating <= 5):
        conn.close()
        raise HTTPException(status_code=400, detail="Rating must be an integer between 1 and 5.")

    existing = conn.execute("SELECT id FROM feedback WHERE ticket_id = ?", (ticket_id,)).fetchone()
    if existing:
        conn.close()
        raise HTTPException(status_code=409, detail="This request has already been rated and cannot be rated twice.")

    now_iso = datetime.now().isoformat(timespec="seconds")
    conn.execute(
        "INSERT INTO feedback (ticket_id, student_id, rating, comment, created_at) VALUES (?, ?, ?, ?, ?)",
        (ticket_id, user["id"], payload.rating, (payload.comment or "").strip(), now_iso)
    )
    conn.execute(
        "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
        (ticket_id, now_iso, req["student_name"], f"Service Rated ({payload.rating}/5)", (payload.comment or "").strip() or "No comment.")
    )
    log_audit(conn, user["id"], req["student_name"], "RATE_SERVICE", ticket_id, f"Rating: {payload.rating}/5")
    conn.commit()
    updated = serialize_request(conn, conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone())
    conn.close()
    return {"request": updated}


# UC-06: Supervisor Reports with Filters & Average Resolution Time (FR-06)
@app.get("/api/reports")
def get_reports(
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    office: Optional[str] = Query(default=None),
    req_type: Optional[str] = Query(default=None),
    user: dict = Depends(require_roles("supervisor", "admin"))
):
    conn = get_db()
    where_clauses = []
    params = []

    if start_date:
        where_clauses.append("SUBSTR(r.created_at, 1, 10) >= ?")
        params.append(start_date.strip())
    if end_date:
        where_clauses.append("SUBSTR(r.created_at, 1, 10) <= ?")
        params.append(end_date.strip())
    if office:
        where_clauses.append("r.office = ?")
        params.append(office.strip())
    if req_type:
        where_clauses.append("r.type = ?")
        params.append(req_type.strip())

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

    rows = conn.execute(f"""
        SELECT r.*, f.rating as fb_rating
        FROM requests r
        LEFT JOIN feedback f ON f.ticket_id = r.ticket_id
        {where_sql}
    """, params).fetchall()

    total = len(rows)
    open_cnt = sum(1 for r in rows if r["status"] == "Open")
    prog_cnt = sum(1 for r in rows if r["status"] in ("In Progress", "Waiting for Student"))
    esc_cnt = sum(1 for r in rows if r["status"] == "Escalated")
    closed_cnt = sum(1 for r in rows if r["status"] == "Closed")

    res_hours_list = []
    on_time_closed = 0
    ratings = []
    office_map = {}
    type_map = {}

    for r in rows:
        off = r["office"]
        office_map.setdefault(off, {"office": off, "total": 0, "closed": 0, "escalated": 0, "res_hours": [], "ratings": []})
        office_map[off]["total"] += 1
        if r["status"] == "Closed":
            office_map[off]["closed"] += 1
            if r["closed_at"]:
                hrs = max((datetime.fromisoformat(r["closed_at"]) - datetime.fromisoformat(r["created_at"])).total_seconds() / 3600.0, 0.0)
                res_hours_list.append(hrs)
                office_map[off]["res_hours"].append(hrs)
                if datetime.fromisoformat(r["closed_at"]) <= datetime.fromisoformat(r["deadline"]):
                    on_time_closed += 1
        if r["status"] == "Escalated" or r["escalated"] == 1:
            office_map[off]["escalated"] += 1
        if r["fb_rating"] is not None:
            ratings.append(r["fb_rating"])
            office_map[off]["ratings"].append(r["fb_rating"])

        type_map[r["type"]] = type_map.get(r["type"], 0) + 1

    avg_res = round(sum(res_hours_list) / len(res_hours_list), 2) if res_hours_list else 0.0
    avg_rating = round(sum(ratings) / len(ratings), 2) if ratings else 0.0
    sla_rate = round((on_time_closed / len(res_hours_list)) * 100, 1) if res_hours_list else 100.0

    by_office = []
    for off, d in sorted(office_map.items()):
        by_office.append({
            "office": off,
            "total": d["total"],
            "closed": d["closed"],
            "escalated": d["escalated"],
            "avg_resolution_hours": round(sum(d["res_hours"]) / len(d["res_hours"]), 2) if d["res_hours"] else None,
            "avg_rating": round(sum(d["ratings"]) / len(d["ratings"]), 2) if d["ratings"] else None,
        })

    conn.close()
    return {
        "filters": {"start_date": start_date, "end_date": end_date, "office": office, "req_type": req_type},
        "kpis": {
            "total": total,
            "open": open_cnt,
            "in_progress": prog_cnt,
            "escalated": esc_cnt,
            "closed": closed_cnt,
            "avg_resolution_hours": avg_res,
            "sla_compliance_rate": sla_rate,
            "avg_rating": avg_rating,
            "rating_count": len(ratings),
        },
        "by_office": by_office,
        "by_type": [{"type": k, "count": v} for k, v in sorted(type_map.items())],
    }


# UC-07: Admin Users (Create, Edit, Enable/Disable), SLA & Audit Trail
@app.get("/api/admin/overview")
def admin_overview(user: dict = Depends(require_roles("admin"))):
    conn = get_db()
    users = conn.execute("SELECT id, name, email, role, office, faculty, active FROM users ORDER BY role, id").fetchall()
    slas = conn.execute("SELECT office, sla_hours FROM offices_sla ORDER BY office").fetchall()
    audits = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100").fetchall()
    notifs = conn.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT 50").fetchall()
    conn.close()
    return {
        "users": [dict(u) for u in users],
        "slas": [dict(s) for s in slas],
        "audit_logs": [dict(a) for a in audits],
        "notifications": [dict(n) for n in notifs]
    }


@app.post("/api/admin/users")
def create_user(payload: CreateUserPayload, admin: dict = Depends(require_roles("admin"))):
    if payload.role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail="Invalid role.")
    if payload.role == "staff" and (not payload.office or payload.office not in VALID_OFFICES):
        raise HTTPException(status_code=400, detail="Staff accounts must be assigned to a valid office.")

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (id, name, email, password_hash, role, office, faculty, active) VALUES (?, ?, ?, ?, ?, ?, ?, 1)",
            (
                payload.id.strip(),
                payload.name.strip(),
                payload.email.strip().lower(),
                hash_password(payload.password),
                payload.role,
                payload.office if payload.role == "staff" else None,
                payload.faculty
            )
        )
        log_audit(conn, admin["id"], admin["name"], "CREATE_USER", payload.id.strip(), f"Created {payload.role} account for {payload.name.strip()}")
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="User ID or Email already exists.")
    conn.close()
    return {"status": "created"}


@app.patch("/api/admin/users/{target_id}")
def edit_user(target_id: str, payload: EditUserPayload, admin: dict = Depends(require_roles("admin"))):
    if payload.role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail="Invalid role.")
    if payload.role == "staff" and (not payload.office or payload.office not in VALID_OFFICES):
        raise HTTPException(status_code=400, detail="Staff accounts must be assigned to a valid office.")

    conn = get_db()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (target_id,)).fetchone()
    if not target:
        conn.close()
        raise HTTPException(status_code=404, detail="User not found.")

    try:
        office_val = payload.office if payload.role == "staff" else None
        if payload.new_password and payload.new_password.strip():
            conn.execute(
                "UPDATE users SET name = ?, email = ?, role = ?, office = ?, faculty = ?, password_hash = ? WHERE id = ?",
                (payload.name.strip(), payload.email.strip().lower(), payload.role, office_val, payload.faculty or target["faculty"], hash_password(payload.new_password.strip()), target_id)
            )
        else:
            conn.execute(
                "UPDATE users SET name = ?, email = ?, role = ?, office = ?, faculty = ? WHERE id = ?",
                (payload.name.strip(), payload.email.strip().lower(), payload.role, office_val, payload.faculty or target["faculty"], target_id)
            )
        log_audit(conn, admin["id"], admin["name"], "EDIT_USER", target_id, f"Updated user {payload.name.strip()} ({payload.role})")
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="Email address is already used by another account.")
    conn.close()
    return {"status": "updated"}


@app.patch("/api/admin/users/{target_id}/toggle")
def toggle_user(target_id: str, admin: dict = Depends(require_roles("admin"))):
    if target_id == admin["id"]:
        raise HTTPException(status_code=400, detail="Admin cannot disable their own account.")
    conn = get_db()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (target_id,)).fetchone()
    if not target:
        conn.close()
        raise HTTPException(status_code=404, detail="User not found.")
    new_state = 0 if target["active"] == 1 else 1
    conn.execute("UPDATE users SET active = ? WHERE id = ?", (new_state, target_id))
    log_audit(conn, admin["id"], admin["name"], "TOGGLE_USER", target_id, f"Set active={new_state}")
    conn.commit()
    conn.close()
    return {"active": new_state}


@app.patch("/api/admin/sla/{office}")
def update_sla(office: str, payload: UpdateSLAPayload, admin: dict = Depends(require_roles("admin"))):
    if office not in VALID_OFFICES:
        raise HTTPException(status_code=404, detail="Office not found.")
    if payload.sla_hours < 1 or payload.sla_hours > 720:
        raise HTTPException(status_code=400, detail="SLA hours must be between 1 and 720.")
    conn = get_db()
    conn.execute("UPDATE offices_sla SET sla_hours = ? WHERE office = ?", (payload.sla_hours, office))
    log_audit(conn, admin["id"], admin["name"], "UPDATE_SLA", office, f"Updated SLA to {payload.sla_hours} hours")
    conn.commit()
    conn.close()
    return {"office": office, "sla_hours": payload.sla_hours}


# UC-08: Role-Filtered Notification Log (NFR 3.2 privacy fix)
@app.get("/api/notifications")
def get_notifications(user: dict = Depends(get_current_user)):
    conn = get_db()
    if user["role"] == "admin":
        rows = conn.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT 30").fetchall()
    elif user["role"] == "supervisor":
        rows = conn.execute(
            "SELECT * FROM notifications WHERE LOWER(recipient) = LOWER(?) OR channel LIKE '%Supervisor%' ORDER BY id DESC LIMIT 30",
            (user["email"],)
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM notifications WHERE LOWER(recipient) = LOWER(?) ORDER BY id DESC LIMIT 30",
            (user["email"],)
        ).fetchall()
    conn.close()
    return {"notifications": [dict(n) for n in rows]}
