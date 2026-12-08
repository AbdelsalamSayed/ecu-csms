import os
import re
import uuid
import shutil
import hashlib
import sqlite3
from datetime import datetime, timedelta
from typing import Optional, List
from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Depends, Header
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(
    title="ECU Customer Service Management System (CSMS)",
    description="System Analysis & Design [INF 2101] - Egyptian Chinese University",
    version="1.0.0"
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
BASE_DIR = "/tmp/ecu_csms" if IS_VERCEL else os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "csms.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

os.makedirs(BASE_DIR, exist_ok=True)
os.makedirs(UPLOAD_DIR, exist_ok=True)

def hash_password(password: str) -> str:
    salt = "ECU_CSMS_2026_SALT"
    return hashlib.sha256(f"{salt}:{password}".encode("utf-8")).hexdigest()

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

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

def init_db():
    conn = get_db()
    cur = conn.cursor()

    # D2: Users & Roles (NFR 3.3 encrypted passwords)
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

    # SLA Rules per Office
    cur.execute("""
    CREATE TABLE IF NOT EXISTS offices_sla (
        office TEXT PRIMARY KEY,
        sla_hours INTEGER NOT NULL
    )
    """)

    # D1: Requests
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
        escalated INTEGER NOT NULL DEFAULT 0,
        escalation_decision TEXT,
        FOREIGN KEY(student_id) REFERENCES users(id)
    )
    """)

    # Request History Timeline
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

    # D3: Feedback & Ratings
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

    # NFR 3.3: Audit Trail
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

    # UC-08: Email / SMS Gateway Log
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

    # Seed default SLA rules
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

    # Seed D2 Users if empty
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        default_pw = hash_password("1234")
        seed_users = [
            ("692500772", "Abdelsalam Sayed Abdelsalam", "692500772@ecu.edu.eg", default_pw, "student", None, "Faculty of Computers & Information Systems", 1),
            ("692501049", "Fares Fawzy", "692501049@ecu.edu.eg", default_pw, "student", None, "Faculty of Computers & Information Systems", 1),
            ("692600405", "Kirellos Yohanna", "692600405@ecu.edu.eg", default_pw, "student", None, "Faculty of Computers & Information Systems", 1),
            ("STF-01", "Mona Mahmoud (Registrar)", "registrar@ecu.edu.eg", default_pw, "staff", "Registrar", None, 1),
            ("STF-02", "Ahmed Adel (Finance)", "finance@ecu.edu.eg", default_pw, "staff", "Finance", None, 1),
            ("STF-03", "Sara Nabil (Exams Control)", "exams@ecu.edu.eg", default_pw, "staff", "Exams", None, 1),
            ("STF-04", "Omar Tarek (IT Support)", "it@ecu.edu.eg", default_pw, "staff", "IT", None, 1),
            ("STF-05", "Heba Samy (Student Affairs)", "affairs@ecu.edu.eg", default_pw, "staff", "Student Affairs", None, 1),
            ("STF-06", "Dr. Karim Youssef (Advising)", "advising@ecu.edu.eg", default_pw, "staff", "Academic Advising", None, 1),
            ("SUP-01", "Dr. Haytham (Supervisor)", "supervisor@ecu.edu.eg", default_pw, "supervisor", None, None, 1),
            ("ADM-01", "Mohamed Mostafa (System Admin)", "admin@ecu.edu.eg", default_pw, "admin", None, None, 1),
        ]
        cur.executemany(
            "INSERT INTO users (id, name, email, password_hash, role, office, faculty, active) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            seed_users
        )

        # Seed realistic initial tickets in D1
        now = datetime.now()
        t1_created = (now - timedelta(hours=30)).isoformat(timespec="seconds")
        t1_deadline = (now + timedelta(hours=18)).isoformat(timespec="seconds")
        cur.execute("""
            INSERT INTO requests (ticket_id, student_id, student_name, type, description, office, status, created_at, deadline, escalated)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            "CSMS-2026-1001", "692500772", "Abdelsalam Sayed Abdelsalam",
            "Certificate", "Requesting an official enrollment certificate stamped for military postponement.",
            "Registrar", "In Progress", t1_created, t1_deadline, 0
        ))
        cur.execute(
            "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
            ("CSMS-2026-1001", t1_created, "System (UC-01)", "Ticket Created & Routed", "Verified via SIS (UC-09). Routed to Registrar.")
        )
        cur.execute(
            "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
            ("CSMS-2026-1001", (now - timedelta(hours=12)).isoformat(timespec="seconds"), "Mona Mahmoud (Registrar)", "Status -> In Progress", "Student record verified; certificate is being printed and stamped.")
        )

        # Ticket 2: Already past deadline to demonstrate Escalation (UC-04)
        t2_created = (now - timedelta(hours=40)).isoformat(timespec="seconds")
        t2_deadline = (now - timedelta(hours=10)).isoformat(timespec="seconds")
        cur.execute("""
            INSERT INTO requests (ticket_id, student_id, student_name, type, description, office, status, created_at, deadline, escalated)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            "CSMS-2026-1002", "692501049", "Fares Fawzy",
            "Fees", "Installment receipt paid via bank transfer is not reflected on my student portal balance.",
            "Finance", "Open", t2_created, t2_deadline, 0
        ))
        cur.execute(
            "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
            ("CSMS-2026-1002", t2_created, "System (UC-01)", "Ticket Created & Routed", "Verified via SIS (UC-09). Routed to Finance.")
        )

        # Ticket 3: Closed & Rated (UC-05)
        t3_created = (now - timedelta(days=4)).isoformat(timespec="seconds")
        t3_deadline = (now - timedelta(days=3)).isoformat(timespec="seconds")
        cur.execute("""
            INSERT INTO requests (ticket_id, student_id, student_name, type, description, office, status, created_at, deadline, escalated)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            "CSMS-2026-1003", "692500772", "Abdelsalam Sayed Abdelsalam",
            "IT", "University Microsoft 365 email password reset needed before INF 2101 quiz.",
            "IT", "Closed", t3_created, t3_deadline, 0
        ))
        cur.execute(
            "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
            ("CSMS-2026-1003", t3_created, "System (UC-01)", "Ticket Created & Routed", "Routed to IT Support.")
        )
        cur.execute(
            "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
            ("CSMS-2026-1003", (now - timedelta(days=3, hours=18)).isoformat(timespec="seconds"), "Omar Tarek (IT Support)", "Status -> Closed", "Temporary password sent to registered phone number.")
        )
        cur.execute(
            "INSERT INTO feedback (ticket_id, student_id, rating, comment, created_at) VALUES (?, ?, ?, ?, ?)",
            ("CSMS-2026-1003", "692500772", 5, "Very fast response from IT support!", (now - timedelta(days=3, hours=16)).isoformat(timespec="seconds"))
        )

        log_audit(conn, "SYSTEM", "System Initializer", "INIT_DB", "CSMS", "Initialized SQLite D1, D2, D3 tables and seed data.")

    conn.commit()
    conn.close()

init_db()

# --- Pydantic Models ---
class LoginPayload(BaseModel):
    identifier: str
    password: str

class StaffUpdatePayload(BaseModel):
    actor_id: str
    status: str
    note: str
    transfer_office: Optional[str] = None

class SupervisorDecisionPayload(BaseModel):
    supervisor_id: str
    decision: str
    reassign_office: Optional[str] = None

class FeedbackPayload(BaseModel):
    student_id: str
    rating: int
    comment: Optional[str] = ""

class CreateUserPayload(BaseModel):
    admin_id: str
    id: str
    name: str
    email: str
    password: str
    role: str
    office: Optional[str] = None
    faculty: Optional[str] = "Faculty of Computers & Information Systems"

class ToggleUserPayload(BaseModel):
    admin_id: str

class UpdateSLAPayload(BaseModel):
    admin_id: str
    sla_hours: int

# --- Helper Routing Map (Process 1.3) ---
TYPE_TO_OFFICE = {
    "Certificate": "Registrar",
    "Fees": "Finance",
    "Exams": "Exams",
    "IT": "IT",
    "Advising": "Academic Advising",
    "Complaint": "Student Affairs",
}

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
    return req

# --- Routes ---
@app.get("/", response_class=HTMLResponse)
def serve_home():
    index_path = os.path.join(STATIC_DIR, "index.html")
    with open(index_path, "r", encoding="utf-8") as f:
        return f.read()

@app.post("/api/login")
def login(payload: LoginPayload):
    conn = get_db()
    ident = payload.identifier.strip().lower()
    pw_hash = hash_password(payload.password)
    user = conn.execute(
        "SELECT * FROM users WHERE (LOWER(id) = ? OR LOWER(email) = ?)",
        (ident, ident)
    ).fetchone()

    if not user or user["password_hash"] != pw_hash:
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid ID/Email or Password.")
    if user["active"] == 0:
        conn.close()
        raise HTTPException(status_code=403, detail="This account has been disabled by the System Administrator.")

    log_audit(conn, user["id"], user["name"], "LOGIN", user["id"], f"Authenticated as {user['role']}")
    conn.commit()
    user_dict = {k: user[k] for k in user.keys() if k != "password_hash"}
    conn.close()
    return {"user": user_dict}

# UC-09: Verify Student Data against SIS
@app.get("/api/sis/verify/{student_id}")
def verify_student_sis(student_id: str):
    conn = get_db()
    student = conn.execute(
        "SELECT id, name, email, faculty, active FROM users WHERE id = ? AND role = 'student'",
        (student_id.strip(),)
    ).fetchone()
    conn.close()
    if not student or student["active"] == 0:
        raise HTTPException(status_code=404, detail="Student ID not found or inactive in ECU Student Information System (SIS).")
    return {"verified": True, "student": dict(student)}

# UC-01: Submit Request (with real File Upload)
@app.post("/api/requests")
async def create_request(
    student_id: str = Form(...),
    type: str = Form(...),
    description: str = Form(...),
    attachment: Optional[UploadFile] = File(None)
):
    conn = get_db()
    # Step 1.1: Verify student via SIS (UC-09)
    student = conn.execute(
        "SELECT * FROM users WHERE id = ? AND role = 'student' AND active = 1",
        (student_id.strip(),)
    ).fetchone()
    if not student:
        conn.close()
        raise HTTPException(status_code=400, detail="UC-09 Verification Failed: Student record invalid.")

    # Step 1.2: Validate Request
    if not type or not description.strip():
        conn.close()
        raise HTTPException(status_code=400, detail="Request type and description are required.")

    # Step 1.3: Route Request & Attach SLA Deadline
    office = TYPE_TO_OFFICE.get(type, "Student Affairs")
    sla_row = conn.execute("SELECT sla_hours FROM offices_sla WHERE office = ?", (office,)).fetchone()
    sla_hours = sla_row["sla_hours"] if sla_row else 48

    now = datetime.now()
    created_at = now.isoformat(timespec="seconds")
    deadline = (now + timedelta(hours=sla_hours)).isoformat(timespec="seconds")

    # Step 1.4: Generate Unique Ticket Number & Save Real File
    count = conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0] + 1001
    ticket_id = f"CSMS-2026-{count}"

    att_name = None
    att_path = None
    att_type = None
    if attachment and attachment.filename:
        safe_ext = os.path.splitext(attachment.filename)[1]
        stored_filename = f"{ticket_id}_{uuid.uuid4().hex[:8]}{safe_ext}"
        full_path = os.path.join(UPLOAD_DIR, stored_filename)
        with open(full_path, "wb") as buffer:
            shutil.copyfileobj(attachment.file, buffer)
        att_name = attachment.filename
        att_path = stored_filename
        att_type = attachment.content_type

    conn.execute("""
        INSERT INTO requests (ticket_id, student_id, student_name, type, description, attachment_name, attachment_path, attachment_type, office, status, created_at, deadline, escalated)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, 0)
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

# Download / Preview real attached file
@app.get("/api/requests/{ticket_id}/attachment")
def get_attachment(ticket_id: str):
    conn = get_db()
    row = conn.execute("SELECT attachment_name, attachment_path, attachment_type FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
    conn.close()
    if not row or not row["attachment_path"]:
        raise HTTPException(status_code=404, detail="No attachment found for this ticket.")
    full_path = os.path.join(UPLOAD_DIR, row["attachment_path"])
    if not os.path.exists(full_path):
        raise HTTPException(status_code=404, detail="Attachment file missing on server.")
    return FileResponse(path=full_path, filename=row["attachment_name"], media_type=row["attachment_type"] or "application/octet-stream")

# List Requests filtered by Role (NFR 3.1 & 3.2)
@app.get("/api/requests")
def list_requests(role: str, user_id: str, office: Optional[str] = None):
    conn = get_db()
    if role == "student":
        rows = conn.execute("SELECT * FROM requests WHERE student_id = ? ORDER BY created_at DESC", (user_id,)).fetchall()
    elif role == "staff":
        if office:
            rows = conn.execute("SELECT * FROM requests WHERE office = ? ORDER BY created_at DESC", (office,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM requests ORDER BY created_at DESC").fetchall()
    else:
        rows = conn.execute("SELECT * FROM requests ORDER BY created_at DESC").fetchall()

    results = [serialize_request(conn, r) for r in rows]
    conn.close()
    return {"requests": results}

# UC-03: Office Staff Process / Update / Transfer / Close Request
@app.patch("/api/requests/{ticket_id}/process")
def process_request(ticket_id: str, payload: StaffUpdatePayload):
    conn = get_db()
    req = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
    staff = conn.execute("SELECT * FROM users WHERE id = ?", (payload.actor_id,)).fetchone()
    if not req or not staff:
        conn.close()
        raise HTTPException(status_code=404, detail="Ticket or staff record not found.")

    now = datetime.now().isoformat(timespec="seconds")
    new_office = payload.transfer_office if payload.transfer_office else req["office"]
    action_label = f"Transferred to {new_office}" if payload.transfer_office and payload.transfer_office != req["office"] else f"Status -> {payload.status}"

    conn.execute(
        "UPDATE requests SET status = ?, office = ? WHERE ticket_id = ?",
        (payload.status, new_office, ticket_id)
    )
    conn.execute(
        "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
        (ticket_id, now, staff["name"], action_label, payload.note.strip() or "Updated by office staff.")
    )

    student = conn.execute("SELECT email FROM users WHERE id = ?", (req["student_id"],)).fetchone()
    if student:
        send_notification(
            conn, student["email"], "Email & SMS (UC-08)",
            f"Update on Ticket {ticket_id}",
            f"Status changed to {payload.status} by {staff['name']}. Note: {payload.note}"
        )

    log_audit(conn, staff["id"], staff["name"], "PROCESS_REQUEST", ticket_id, f"{action_label}: {payload.note}")
    conn.commit()
    updated = serialize_request(conn, conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone())
    conn.close()
    return {"request": updated}

# UC-04: Escalate Late Requests (Temporal Event / Time Actor)
@app.post("/api/escalations/run")
def run_deadline_check():
    conn = get_db()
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

    conn.commit()
    conn.close()
    return {"escalated_count": len(escalated_ids), "escalated_tickets": escalated_ids}

# Simulate a ticket passing its deadline for live demo purposes
@app.post("/api/requests/{ticket_id}/simulate-overdue")
def simulate_overdue(ticket_id: str):
    conn = get_db()
    past_deadline = (datetime.now() - timedelta(hours=2)).isoformat(timespec="seconds")
    conn.execute("UPDATE requests SET deadline = ? WHERE ticket_id = ?", (past_deadline, ticket_id))
    conn.commit()
    conn.close()
    return run_deadline_check()

# UC-04: Supervisor Escalation Decision
@app.post("/api/requests/{ticket_id}/supervisor-decision")
def supervisor_decision(ticket_id: str, payload: SupervisorDecisionPayload):
    conn = get_db()
    sup = conn.execute("SELECT * FROM users WHERE id = ?", (payload.supervisor_id,)).fetchone()
    req = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
    if not sup or not req:
        conn.close()
        raise HTTPException(status_code=404, detail="Supervisor or ticket not found.")

    now_iso = datetime.now().isoformat(timespec="seconds")
    new_deadline = (datetime.now() + timedelta(hours=24)).isoformat(timespec="seconds")
    target_office = payload.reassign_office if payload.reassign_office else req["office"]

    conn.execute(
        "UPDATE requests SET status = 'In Progress', escalated = 0, office = ?, deadline = ?, escalation_decision = ? WHERE ticket_id = ?",
        (target_office, new_deadline, payload.decision, ticket_id)
    )
    conn.execute(
        "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
        (ticket_id, now_iso, sup["name"], "Supervisor Decision Recorded", f"Decision: {payload.decision} (Assigned to {target_office}, +24h extension).")
    )
    log_audit(conn, sup["id"], sup["name"], "SUPERVISOR_DECISION", ticket_id, payload.decision)
    conn.commit()
    updated = serialize_request(conn, conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone())
    conn.close()
    return {"request": updated}

# UC-05: Rate Service (D3: Feedback & Ratings)
@app.post("/api/requests/{ticket_id}/rate")
def rate_service(ticket_id: str, payload: FeedbackPayload):
    conn = get_db()
    req = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
    if not req:
        conn.close()
        raise HTTPException(status_code=404, detail="Ticket not found.")
    if req["status"] != "Closed":
        conn.close()
        raise HTTPException(status_code=400, detail="Only closed requests can be rated.")
    if not (1 <= payload.rating <= 5):
        conn.close()
        raise HTTPException(status_code=400, detail="Rating must be an integer between 1 and 5.")

    now_iso = datetime.now().isoformat(timespec="seconds")
    conn.execute(
        "INSERT OR REPLACE INTO feedback (ticket_id, student_id, rating, comment, created_at) VALUES (?, ?, ?, ?, ?)",
        (ticket_id, payload.student_id, payload.rating, payload.comment.strip(), now_iso)
    )
    conn.execute(
        "INSERT INTO request_history (ticket_id, timestamp, actor, action, note) VALUES (?, ?, ?, ?, ?)",
        (ticket_id, now_iso, req["student_name"], f"Service Rated ({payload.rating}/5 ★)", payload.comment.strip() or "No comment.")
    )
    log_audit(conn, payload.student_id, req["student_name"], "RATE_SERVICE", ticket_id, f"Rating: {payload.rating}/5")
    conn.commit()
    updated = serialize_request(conn, conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone())
    conn.close()
    return {"request": updated}

# UC-06: Supervisor Reports & Analytics
@app.get("/api/reports")
def get_reports():
    conn = get_db()
    total = conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
    open_cnt = conn.execute("SELECT COUNT(*) FROM requests WHERE status = 'Open'").fetchone()[0]
    prog_cnt = conn.execute("SELECT COUNT(*) FROM requests WHERE status = 'In Progress'").fetchone()[0]
    esc_cnt = conn.execute("SELECT COUNT(*) FROM requests WHERE status = 'Escalated'").fetchone()[0]
    closed_cnt = conn.execute("SELECT COUNT(*) FROM requests WHERE status = 'Closed'").fetchone()[0]
    avg_rating_row = conn.execute("SELECT AVG(rating), COUNT(*) FROM feedback").fetchone()
    avg_rating = round(avg_rating_row[0], 2) if avg_rating_row[0] else 0.0
    rating_count = avg_rating_row[1]

    by_office = conn.execute("""
        SELECT office,
               COUNT(*) as total,
               SUM(CASE WHEN status = 'Closed' THEN 1 ELSE 0 END) as closed,
               SUM(CASE WHEN status = 'Escalated' THEN 1 ELSE 0 END) as escalated
        FROM requests GROUP BY office
    """).fetchall()

    by_type = conn.execute("SELECT type, COUNT(*) as count FROM requests GROUP BY type").fetchall()
    conn.close()
    return {
        "kpis": {
            "total": total,
            "open": open_cnt,
            "in_progress": prog_cnt,
            "escalated": esc_cnt,
            "closed": closed_cnt,
            "avg_rating": avg_rating,
            "rating_count": rating_count
        },
        "by_office": [dict(r) for r in by_office],
        "by_type": [dict(r) for r in by_type]
    }

# UC-07: Admin Users, SLA, Audit Trail & Notifications
@app.get("/api/admin/overview")
def admin_overview():
    conn = get_db()
    users = conn.execute("SELECT id, name, email, role, office, faculty, active FROM users ORDER BY role, id").fetchall()
    slas = conn.execute("SELECT office, sla_hours FROM offices_sla ORDER BY office").fetchall()
    audits = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50").fetchall()
    notifs = conn.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT 30").fetchall()
    conn.close()
    return {
        "users": [dict(u) for u in users],
        "slas": [dict(s) for s in slas],
        "audit_logs": [dict(a) for a in audits],
        "notifications": [dict(n) for n in notifs]
    }

@app.post("/api/admin/users")
def create_user(payload: CreateUserPayload):
    conn = get_db()
    admin = conn.execute("SELECT * FROM users WHERE id = ? AND role = 'admin'", (payload.admin_id,)).fetchone()
    if not admin:
        conn.close()
        raise HTTPException(status_code=403, detail="Unauthorized.")
    try:
        conn.execute(
            "INSERT INTO users (id, name, email, password_hash, role, office, faculty, active) VALUES (?, ?, ?, ?, ?, ?, ?, 1)",
            (payload.id.strip(), payload.name.strip(), payload.email.strip().lower(), hash_password(payload.password), payload.role, payload.office, payload.faculty)
        )
        log_audit(conn, admin["id"], admin["name"], "CREATE_USER", payload.id, f"Created {payload.role} account for {payload.name}")
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="User ID or Email already exists.")
    conn.close()
    return {"status": "created"}

@app.patch("/api/admin/users/{target_id}/toggle")
def toggle_user(target_id: str, payload: ToggleUserPayload):
    conn = get_db()
    admin = conn.execute("SELECT * FROM users WHERE id = ? AND role = 'admin'", (payload.admin_id,)).fetchone()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (target_id,)).fetchone()
    if not admin or not target:
        conn.close()
        raise HTTPException(status_code=404, detail="User not found.")
    new_state = 0 if target["active"] == 1 else 1
    conn.execute("UPDATE users SET active = ? WHERE id = ?", (new_state, target_id))
    log_audit(conn, admin["id"], admin["name"], "TOGGLE_USER", target_id, f"Set active={new_state}")
    conn.commit()
    conn.close()
    return {"active": new_state}

@app.patch("/api/admin/sla/{office}")
def update_sla(office: str, payload: UpdateSLAPayload):
    conn = get_db()
    admin = conn.execute("SELECT * FROM users WHERE id = ? AND role = 'admin'", (payload.admin_id,)).fetchone()
    if not admin:
        conn.close()
        raise HTTPException(status_code=403, detail="Unauthorized.")
    conn.execute("UPDATE offices_sla SET sla_hours = ? WHERE office = ?", (payload.sla_hours, office))
    log_audit(conn, admin["id"], admin["name"], "UPDATE_SLA", office, f"Updated SLA to {payload.sla_hours} hours")
    conn.commit()
    conn.close()
    return {"office": office, "sla_hours": payload.sla_hours}

@app.get("/api/notifications")
def get_notifications():
    conn = get_db()
    notifs = conn.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT 25").fetchall()
    conn.close()
    return {"notifications": [dict(n) for n in notifs]}
