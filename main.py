"""
ECU Customer Service Management System (CSMS) - Backend API (v2)
Course: System Analysis and Design (INF 2101)
Security upgrades:
- Stateless HMAC-SHA256 Bearer tokens (serverless/Vercel safe)
- Salted PBKDF2-HMAC-SHA256 password hashing (100,000 iterations)
- Strict Role-Based Access Control (RBAC) on every endpoint
- Upload allowlist, size limit, UUID disk naming, and Path Traversal protection
- Security response headers (nosniff, DENY framing, Referrer-Policy)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
IS_VERCEL = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))

# Use writable /tmp storage on Vercel serverless; local directory otherwise
DATA_DIR = Path("/tmp/ecu_csms_v2") if IS_VERCEL else BASE_DIR
DB_PATH = Path(os.environ.get("CSMS_DB_PATH", str(DATA_DIR / "csms_data.db")))
UPLOAD_DIR = Path(os.environ.get("CSMS_UPLOAD_DIR", str(DATA_DIR / "uploads")))

# Secret key for stateless HMAC-SHA256 bearer tokens.
# Always set CSMS_SECRET_KEY in production environment variables (e.g. Vercel).
SECRET_KEY = os.environ.get("CSMS_SECRET_KEY", "ecu-csms-v2-dev-secret-change-in-production")
TOKEN_TTL_SECONDS = int(os.environ.get("CSMS_TOKEN_TTL_SECONDS", str(60 * 60 * 12)))  # 12 hours
PBKDF2_ITERATIONS = 100_000

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
ALLOWED_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".doc", ".docx", ".txt", ".csv", ".xlsx"}

OFFICES = [
    "Registrar",
    "Finance",
    "Exams",
    "IT",
    "Student Affairs",
    "Academic Advising",
]

VALID_STATUSES = {"Open", "In Progress", "Closed", "Escalated"}
VALID_PRIORITIES = {"Low", "Medium", "High", "Urgent"}
VALID_ROLES = {"student", "staff", "supervisor", "admin"}

# Category -> Default Office Routing
CATEGORIES: dict[str, dict[str, str]] = {
    "Certificates & Transcripts": {"office": "Registrar", "ar": "الشهادات وبيان الدرجات"},
    "Enrollment & Registration": {"office": "Registrar", "ar": "القيد وإثبات القيد"},
    "Tuition & Payments": {"office": "Finance", "ar": "المصروفات والسداد"},
    "Tuition Deferment": {"office": "Finance", "ar": "تأجيل وتقسيط المصروفات"},
    "Exam Schedule & Excuses": {"office": "Exams", "ar": "الامتحانات والأعذار"},
    "Grade Appeal": {"office": "Exams", "ar": "التظلمات ومراجعة الدرجات"},
    "IT & Portal Support": {"office": "IT", "ar": "الدعم الفني والمنصة"},
    "University Email & Password": {"office": "IT", "ar": "الإيميل الجامعي وكلمة المرور"},
    "Academic Advising": {"office": "Academic Advising", "ar": "الإرشاد الأكاديمي وتسجيل المواد"},
    "Course Add/Drop": {"office": "Academic Advising", "ar": "إضافة وحذف المقررات"},
    "Student ID & Cards": {"office": "Student Affairs", "ar": "كارنيه الجامعة والبطاقات"},
    "Activities & Housing": {"office": "Student Affairs", "ar": "الأنشطة والرعاية الطلابية"},
}

DEFAULT_SLA_HOURS: dict[str, int] = {
    "Registrar": 48,
    "Finance": 72,
    "Exams": 48,
    "IT": 24,
    "Student Affairs": 48,
    "Academic Advising": 48,
}

# Simulated SIS records for UC-09 verification
MOCK_SIS_RECORDS: dict[str, dict[str, Any]] = {
    "692500772": {
        "student_id": "692500772",
        "full_name": "Abdelsalam Sayed Abdelsalam",
        "faculty": "Computer Science & Information Technology",
        "level": 2,
        "group": "O3",
        "gpa": 3.26,
        "enrollment_status": "Active",
        "financial_hold": False,
        "advisor": "Hany Samir",
    },
    "692501049": {
        "student_id": "692501049",
        "full_name": "Fares Fawzy",
        "faculty": "Computer Science & Information Technology",
        "level": 2,
        "group": "O3",
        "gpa": 3.12,
        "enrollment_status": "Active",
        "financial_hold": False,
        "advisor": "Hany Samir",
    },
    "692600405": {
        "student_id": "692600405",
        "full_name": "Kirellos Yohanna",
        "faculty": "Computer Science & Information Technology",
        "level": 1,
        "group": "O1",
        "gpa": 3.40,
        "enrollment_status": "Active",
        "financial_hold": True,
        "advisor": "Hany Samir",
    },
}

# ---------------------------------------------------------------------------
# Security & Crypto Helpers
# ---------------------------------------------------------------------------
def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat()


def hash_password(password: str, salt_hex: Optional[str] = None) -> str:
    """Hash password using PBKDF2-HMAC-SHA256 with 100,000 iterations and random 16-byte salt."""
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify password against stored PBKDF2 hash in constant time."""
    try:
        algo, iters_str, salt_hex, expected_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters_str)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), iters)
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_token(user_row: dict[str, Any]) -> str:
    """Issue stateless HMAC-SHA256 bearer token."""
    now = int(time.time())
    payload = {
        "uid": user_row["id"],
        "email": user_row["email"],
        "role": user_row["role"],
        "office": user_row["office"],
        "name": user_row["name"],
        "iat": now,
        "exp": now + TOKEN_TTL_SECONDS,
        "jti": secrets.token_hex(8),
    }
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    sig = hmac.new(SECRET_KEY.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def verify_token(token: str) -> dict[str, Any]:
    """Validate HMAC-SHA256 signature and expiration."""
    if not token or "." not in token:
        raise HTTPException(status_code=401, detail="Invalid authentication token.")
    parts = token.split(".")
    if len(parts) != 2:
        raise HTTPException(status_code=401, detail="Malformed authentication token.")
    payload_b64, sig_b64 = parts
    expected_sig = hmac.new(
        SECRET_KEY.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256
    ).digest()
    if not hmac.compare_digest(_b64url_encode(expected_sig), sig_b64):
        raise HTTPException(status_code=401, detail="Invalid token signature.")
    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=401, detail="Unable to decode token payload.")
    if int(payload.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=401, detail="Token expired. Please sign in again.")
    return payload


def sanitize_filename(filename: str) -> str:
    """Strip directory components and dangerous characters from uploaded file names."""
    base = os.path.basename(filename or "file").strip()
    cleaned = re.sub(r"[^A-Za-z0-9._\-\u0600-\u06FF ]+", "_", base)
    cleaned = cleaned.strip(" ._") or "attachment"
    return cleaned[:120]


def generate_ticket_id(conn: sqlite3.Connection) -> str:
    row = conn.execute("SELECT COUNT(*) AS c FROM requests").fetchone()
    seq = (row["c"] if row else 0) + 1001
    while True:
        candidate = f"ECU-{seq}"
        exists = conn.execute("SELECT 1 FROM requests WHERE ticket_id = ?", (candidate,)).fetchone()
        if not exists:
            return candidate
        seq += 1


# ---------------------------------------------------------------------------
# Database Layer (SQLite)
# ---------------------------------------------------------------------------
@contextmanager
def get_conn():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Create tables and seed initial ECU CSMS data idempotently."""
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                office TEXT,
                student_id TEXT,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sla_policies (
                office TEXT PRIMARY KEY,
                sla_hours INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS requests (
                ticket_id TEXT PRIMARY KEY,
                student_id_fk INTEGER NOT NULL,
                student_email TEXT NOT NULL,
                student_name TEXT NOT NULL,
                student_code TEXT,
                category TEXT NOT NULL,
                office TEXT NOT NULL,
                priority TEXT NOT NULL DEFAULT 'Medium',
                subject TEXT NOT NULL,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Open',
                assigned_staff_email TEXT,
                official_response TEXT,
                sis_verified INTEGER NOT NULL DEFAULT 0,
                sis_snapshot TEXT,
                attachment_name TEXT,
                attachment_stored TEXT,
                attachment_mime TEXT,
                attachment_size INTEGER,
                sla_hours INTEGER NOT NULL,
                sla_deadline TEXT NOT NULL,
                escalated_at TEXT,
                escalation_reason TEXT,
                supervisor_decision TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                resolved_at TEXT,
                FOREIGN KEY (student_id_fk) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS replies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_id TEXT NOT NULL,
                sender_email TEXT NOT NULL,
                sender_name TEXT NOT NULL,
                sender_role TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (ticket_id) REFERENCES requests(ticket_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_id TEXT UNIQUE NOT NULL,
                student_email TEXT NOT NULL,
                rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
                comment TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (ticket_id) REFERENCES requests(ticket_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_id TEXT,
                actor_email TEXT NOT NULL,
                actor_role TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipient_email TEXT NOT NULL,
                ticket_id TEXT,
                channel TEXT NOT NULL,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS faqs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL,
                question_en TEXT NOT NULL,
                answer_en TEXT NOT NULL,
                question_ar TEXT NOT NULL,
                answer_ar TEXT NOT NULL
            );
            """
        )

        # Seed SLA policies
        now_iso = iso_now()
        for office, hours in DEFAULT_SLA_HOURS.items():
            conn.execute(
                "INSERT OR IGNORE INTO sla_policies (office, sla_hours, updated_at) VALUES (?, ?, ?)",
                (office, hours, now_iso),
            )

        # Seed default users if table is empty
        user_count = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        if user_count == 0:
            demo_pass_hash = hash_password("1234")
            seed_users = [
                # Students
                ("692500772@ecu.edu.eg", "Abdelsalam Sayed Abdelsalam", demo_pass_hash, "student", None, "692500772"),
                ("692501049@ecu.edu.eg", "Fares Fawzy", demo_pass_hash, "student", None, "692501049"),
                ("692600405@ecu.edu.eg", "Kirellos Yohanna", demo_pass_hash, "student", None, "692600405"),
                # Staff (6 offices)
                ("registrar@ecu.edu.eg", "Sara Ahmed", demo_pass_hash, "staff", "Registrar", None),
                ("finance@ecu.edu.eg", "Omar Hassan", demo_pass_hash, "staff", "Finance", None),
                ("exams@ecu.edu.eg", "Mona Khaled", demo_pass_hash, "staff", "Exams", None),
                ("it@ecu.edu.eg", "Karim Adel", demo_pass_hash, "staff", "IT", None),
                ("affairs@ecu.edu.eg", "Nour Tarek", demo_pass_hash, "staff", "Student Affairs", None),
                ("advising@ecu.edu.eg", "Hany Samir", demo_pass_hash, "staff", "Academic Advising", None),
                # Supervisor & Admin
                ("supervisor@ecu.edu.eg", "Dr. Haytham", demo_pass_hash, "supervisor", "All", None),
                ("admin@ecu.edu.eg", "Mohamed Mostafa", demo_pass_hash, "admin", "All", None),
            ]
            for email, name, pw_hash, role, office, stu_code in seed_users:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO users (email, name, password_hash, role, office, student_id, is_active, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (email, name, pw_hash, role, office, stu_code, now_iso),
                )

        # Seed FAQs if empty
        faq_count = conn.execute("SELECT COUNT(*) AS c FROM faqs").fetchone()["c"]
        if faq_count == 0:
            seed_faqs = [
                (
                    "Registrar",
                    "How do I request an enrollment certificate or official transcript?",
                    "Submit a new request under 'Certificates & Transcripts'. The Registrar office processes it within 48 SLA hours after SIS verification (UC-09). You will be notified by Email/SMS when ready for pickup.",
                    "إزاي أطلب شهادة قيد أو بيان درجات رسمي؟",
                    "قدم طلب جديد تحت تصنيف «الشهادات وبيان الدرجات»، وهيتم تحويله تلقائياً لمكتب شؤون القيد (Registrar) وتنفيذه خلال 48 ساعة عمل بعد التحقق عبر نظام SIS، وهيوصلك إشعار عند الجاهزية.",
                ),
                (
                    "IT",
                    "I forgot my university portal / email password. What should I do?",
                    "Open a ticket under 'University Email & Password' and attach a clear photo of your student ID if possible. The IT office responds within 24 hours.",
                    "نسيت كلمة مرور بوابة الجامعة أو الإيميل الجامعي، أعمل إيه؟",
                    "افتح طلب تحت تصنيف «الإيميل الجامعي وكلمة المرور» وأرفق صورة واضحة للكارنيه الجامعي إن أمكن، ومكتب تكنولوجيا المعلومات هيرد عليك خلال 24 ساعة.",
                ),
                (
                    "Finance",
                    "Can I request tuition fee deferment or installments?",
                    "Yes. Choose 'Tuition Deferment' under the Finance office, attach supporting documents, and allow up to 72 SLA hours for financial review.",
                    "هل يمكن طلب تأجيل أو تقسيط المصروفات الدراسية؟",
                    "نعم، اختر تصنيف «تأجيل وتقسيط المصروفات» الموجه لقسم المالية مع إرفاق المستندات الداعمة، وتستغرق المراجعة بحد أقصى 72 ساعة.",
                ),
                (
                    "Supervisor",
                    "How does automatic escalation work when a request is overdue?",
                    "If a ticket remains Open or In Progress past its office SLA deadline, the automated escalation check marks it as Escalated and alerts the Supervisor (Dr. Haytham) to intervene and issue a decision.",
                    "كيف يعمل التصعيد التلقائي عند تأخر حل الطلب؟",
                    "إذا تجاوز الطلب وقت الاستجابة المحدد (SLA) وهو ما زال مفتوحاً أو قيد التنفيذ، يتم تصعيده تلقائياً إلى حالة Escalated وإرسال إشعار فوري للمشرف (د. هيثم) لاتخاذ قرار.",
                ),
                (
                    "General",
                    "How do I rate the service after my request is closed?",
                    "Open your Closed ticket from 'My Requests' and submit a 1–5 star rating along with an optional comment. Your feedback helps improve university service KPIs.",
                    "إزاي أقيّم الخدمة بعد إغلاق الطلب؟",
                    "افتح الطلب المغلق من قائمة «طلباتي» وأرسل تقييمك من 1 إلى 5 نجوم مع تعليق اختياري. تقييمك بيساعد في تحسين مؤشرات الأداء.",
                ),
            ]
            conn.executemany(
                "INSERT INTO faqs (category, question_en, answer_en, question_ar, answer_ar) VALUES (?, ?, ?, ?, ?)",
                seed_faqs,
            )

        # Seed realistic demo requests if empty
        req_count = conn.execute("SELECT COUNT(*) AS c FROM requests").fetchone()["c"]
        if req_count == 0:
            now = utc_now()
            u_abdel = conn.execute("SELECT * FROM users WHERE email = ?", ("692500772@ecu.edu.eg",)).fetchone()
            u_fares = conn.execute("SELECT * FROM users WHERE email = ?", ("692501049@ecu.edu.eg",)).fetchone()
            u_kirellos = conn.execute("SELECT * FROM users WHERE email = ?", ("692600405@ecu.edu.eg",)).fetchone()

            if u_abdel and u_fares and u_kirellos:
                samples = [
                    {
                        "ticket_id": "ECU-1001",
                        "user": u_abdel,
                        "category": "Certificates & Transcripts",
                        "office": "Registrar",
                        "priority": "Medium",
                        "subject": "Official Enrollment Letter (Arabic & English)",
                        "description": "I need a stamped enrollment certificate for the GitHub Student Pack / bank verification.",
                        "status": "Closed",
                        "assigned": "registrar@ecu.edu.eg",
                        "response": "Enrollment letter issued and verified against SIS. Ready for pickup at Window 2.",
                        "sis_verified": 1,
                        "created_at": now - timedelta(hours=40),
                        "resolved_at": now - timedelta(hours=18),
                        "sla_hours": 48,
                        "rating": (5, "Very fast and smooth response from the Registrar office!"),
                    },
                    {
                        "ticket_id": "ECU-1002",
                        "user": u_fares,
                        "category": "IT & Portal Support",
                        "office": "IT",
                        "priority": "High",
                        "subject": "University email password reset needed",
                        "description": "Unable to access Microsoft 365 Web Excel with my student account since yesterday.",
                        "status": "In Progress",
                        "assigned": "it@ecu.edu.eg",
                        "response": "Account ticket picked up. Reset link is being prepared after ID verification.",
                        "sis_verified": 1,
                        "created_at": now - timedelta(hours=10),
                        "resolved_at": None,
                        "sla_hours": 24,
                        "rating": None,
                    },
                    {
                        "ticket_id": "ECU-1003",
                        "user": u_kirellos,
                        "category": "Tuition Deferment",
                        "office": "Finance",
                        "priority": "High",
                        "subject": "Request to split second installment",
                        "description": "Requesting a two-week deferment plan for the remaining tuition balance.",
                        "status": "Open",
                        "assigned": None,
                        "response": None,
                        "sis_verified": 0,
                        "created_at": now - timedelta(hours=80),  # intentionally overdue for demo
                        "resolved_at": None,
                        "sla_hours": 72,
                        "rating": None,
                    },
                    {
                        "ticket_id": "ECU-1004",
                        "user": u_abdel,
                        "category": "Grade Appeal",
                        "office": "Exams",
                        "priority": "Urgent",
                        "subject": "Midterm paper recount - INF 2101",
                        "description": "Requesting manual verification of Question 3 marking on the System Analysis midterm.",
                        "status": "Escalated",
                        "assigned": "exams@ecu.edu.eg",
                        "response": "Initial sheet retrieved; awaiting department committee review.",
                        "sis_verified": 1,
                        "created_at": now - timedelta(hours=65),
                        "resolved_at": None,
                        "sla_hours": 48,
                        "escalated_at": now - timedelta(hours=12),
                        "escalation_reason": "SLA deadline (48h) exceeded without resolution.",
                        "rating": None,
                    },
                    {
                        "ticket_id": "ECU-1005",
                        "user": u_fares,
                        "category": "Academic Advising",
                        "office": "Academic Advising",
                        "priority": "Low",
                        "subject": "Confirmation of Spring semester electives",
                        "description": "Would like advice on choosing between AI Fundamentals and Mobile Development.",
                        "status": "Closed",
                        "assigned": "advising@ecu.edu.eg",
                        "response": "Approved both prerequisites. Recommended AI Fundamentals for Level 2 Group O3.",
                        "sis_verified": 1,
                        "created_at": now - timedelta(hours=36),
                        "resolved_at": now - timedelta(hours=8),
                        "sla_hours": 48,
                        "rating": (4, "Helpful recommendation, thank you Dr. Hany."),
                    },
                ]

                for s in samples:
                    u = s["user"]
                    created = s["created_at"]
                    deadline = created + timedelta(hours=s["sla_hours"])
                    resolved_iso = s["resolved_at"].isoformat() if s["resolved_at"] else None
                    updated_iso = resolved_iso or (s.get("escalated_at").isoformat() if s.get("escalated_at") else now.isoformat())
                    sis_snap = json.dumps(MOCK_SIS_RECORDS.get(u["student_id"], {})) if s["sis_verified"] else None

                    conn.execute(
                        """
                        INSERT INTO requests (
                            ticket_id, student_id_fk, student_email, student_name, student_code,
                            category, office, priority, subject, description, status,
                            assigned_staff_email, official_response, sis_verified, sis_snapshot,
                            sla_hours, sla_deadline, escalated_at, escalation_reason,
                            created_at, updated_at, resolved_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            s["ticket_id"], u["id"], u["email"], u["name"], u["student_id"],
                            s["category"], s["office"], s["priority"], s["subject"], s["description"],
                            s["status"], s["assigned"], s["response"], s["sis_verified"], sis_snap,
                            s["sla_hours"], deadline.isoformat(),
                            s.get("escalated_at").isoformat() if s.get("escalated_at") else None,
                            s.get("escalation_reason"),
                            created.isoformat(), updated_iso, resolved_iso,
                        ),
                    )
                    log_audit(conn, s["ticket_id"], u["email"], "student", "CREATED", f"Routed to {s['office']} (SLA: {s['sla_hours']}h)")
                    if s["assigned"]:
                        log_audit(conn, s["ticket_id"], s["assigned"], "staff", "STATUS_UPDATE", f"Status set to {s['status']}")
                    if s.get("rating"):
                        rating_val, comment_val = s["rating"]
                        conn.execute(
                            "INSERT INTO feedback (ticket_id, student_email, rating, comment, created_at) VALUES (?, ?, ?, ?, ?)",
                            (s["ticket_id"], u["email"], rating_val, comment_val, updated_iso),
                        )
                    if s["status"] == "Escalated":
                        create_notification(
                            conn, "supervisor@ecu.edu.eg", s["ticket_id"], "EMAIL+SMS",
                            f"Escalated Ticket {s['ticket_id']}",
                            f"Ticket '{s['subject']}' exceeded the {s['sla_hours']}h SLA in {s['office']}.",
                        )

                create_notification(
                    conn, u_abdel["email"], "ECU-1001", "EMAIL",
                    "Ticket ECU-1001 Closed",
                    "Your enrollment certificate request has been completed by the Registrar office.",
                )
                create_notification(
                    conn, u_fares["email"], "ECU-1002", "SMS",
                    "Ticket ECU-1002 In Progress",
                    "IT Support is currently reviewing your password reset request.",
                )


def log_audit(conn: sqlite3.Connection, ticket_id: Optional[str], actor_email: str, actor_role: str, action: str, details: str = "") -> None:
    conn.execute(
        "INSERT INTO audit_logs (ticket_id, actor_email, actor_role, action, details, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (ticket_id, actor_email, actor_role, action, details, iso_now()),
    )


def create_notification(conn: sqlite3.Connection, recipient_email: str, ticket_id: Optional[str], channel: str, title: str, body: str) -> None:
    """UC-08: Simulated Email/SMS notification gateway logger."""
    conn.execute(
        "INSERT INTO notifications (recipient_email, ticket_id, channel, title, body, is_read, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)",
        (recipient_email, ticket_id, channel, title, body, iso_now()),
    )


def ensure_db() -> None:
    if not DB_PATH.exists():
        init_db()


# ---------------------------------------------------------------------------
# FastAPI App & Middleware
# ---------------------------------------------------------------------------
app = FastAPI(
    title="ECU Customer Service Management System (CSMS) v2",
    version="2.0.0",
    description="Role-based university support ticketing system with PBKDF2 hashing, HMAC-SHA256 auth, SLA monitoring, and bilingual RTL/LTR interface.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    ensure_db()
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


# Initialize database immediately at import/cold start
init_db()


# ---------------------------------------------------------------------------
# Auth & RBAC Dependencies
# ---------------------------------------------------------------------------
def get_current_user(authorization: Optional[str] = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer authorization token.")
    token = authorization.split(" ", 1)[1].strip()
    payload = verify_token(token)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id, email, name, role, office, student_id, is_active FROM users WHERE id = ?",
            (payload.get("uid"),),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="User account no longer exists.")
    if not row["is_active"]:
        raise HTTPException(status_code=403, detail="Account is deactivated. Contact administrator.")
    return dict(row)


def require_roles(*roles: str):
    def checker(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        if user["role"] not in roles:
            raise HTTPException(status_code=403, detail="Forbidden: insufficient permissions.")
        return user
    return checker


def can_access_ticket(user: dict[str, Any], ticket: sqlite3.Row | dict[str, Any]) -> bool:
    role = user["role"]
    if role in ("supervisor", "admin"):
        return True
    if role == "student":
        return ticket["student_email"] == user["email"]
    if role == "staff":
        return ticket["office"] == user["office"]
    return False


def serialize_ticket(row: sqlite3.Row, feedback_row: Optional[sqlite3.Row] = None) -> dict[str, Any]:
    d = dict(row)
    d["sis_verified"] = bool(d.get("sis_verified"))
    if d.get("sis_snapshot"):
        try:
            d["sis_snapshot"] = json.loads(d["sis_snapshot"])
        except Exception:
            pass
    # Never expose internal server stored filename to clients
    d["has_attachment"] = bool(d.get("attachment_stored"))
    d.pop("attachment_stored", None)

    now = utc_now()
    try:
        deadline = datetime.fromisoformat(d["sla_deadline"])
        d["is_overdue"] = (d["status"] in ("Open", "In Progress")) and (now > deadline)
        d["hours_remaining"] = round((deadline - now).total_seconds() / 3600, 1)
    except Exception:
        d["is_overdue"] = False
        d["hours_remaining"] = None

    if feedback_row:
        d["feedback"] = {
            "rating": feedback_row["rating"],
            "comment": feedback_row["comment"],
            "created_at": feedback_row["created_at"],
        }
    return d


# ---------------------------------------------------------------------------
# Request Models (Pydantic v2)
# ---------------------------------------------------------------------------
class LoginBody(BaseModel):
    email: str = Field(..., min_length=3, max_length=120)
    password: str = Field(..., min_length=1, max_length=120)


class ProcessBody(BaseModel):
    status: Optional[str] = None
    official_response: Optional[str] = Field(default=None, max_length=3000)
    verify_sis: bool = False


class ReplyBody(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)


class RateBody(BaseModel):
    rating: int = Field(..., ge=1, le=5)
    comment: Optional[str] = Field(default="", max_length=1000)


class DecisionBody(BaseModel):
    action: str = Field(..., description="approve_close | reassign | return_in_progress")
    decision_note: str = Field(..., min_length=2, max_length=2000)
    target_office: Optional[str] = None


class CreateUserBody(BaseModel):
    email: str = Field(..., min_length=4, max_length=120)
    name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=4, max_length=120)
    role: str
    office: Optional[str] = None
    student_id: Optional[str] = None


class UpdateSlaBody(BaseModel):
    sla_hours: int = Field(..., ge=1, le=720)


# ---------------------------------------------------------------------------
# Static Frontend Route
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def serve_index():
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        return HTMLResponse("<h1>ECU CSMS v2 Backend is running.</h1><p>static/index.html missing.</p>")
    return FileResponse(str(index_path), media_type="text/html; charset=utf-8")


# ---------------------------------------------------------------------------
# Public Routes
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health_check():
    with get_conn() as conn:
        user_cnt = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        req_cnt = conn.execute("SELECT COUNT(*) AS c FROM requests").fetchone()["c"]
    return {
        "status": "ok",
        "version": "2.0.0",
        "db_users": user_cnt,
        "db_requests": req_cnt,
        "categories": CATEGORIES,
        "offices": OFFICES,
        "timestamp": iso_now(),
    }


@app.get("/api/faq")
def get_faq():
    with get_conn() as conn:
        rows = conn.execute("SELECT id, category, question_en, answer_en, question_ar, answer_ar FROM faqs ORDER BY id ASC").fetchall()
    return {"faqs": [dict(r) for r in rows]}


@app.post("/api/login")
def login(body: LoginBody):
    email = body.email.strip().lower()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE LOWER(email) = ?", (email,)).fetchone()
    if not row or not verify_password(body.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if not row["is_active"]:
        raise HTTPException(status_code=403, detail="This account has been deactivated.")

    user_info = {
        "id": row["id"],
        "email": row["email"],
        "name": row["name"],
        "role": row["role"],
        "office": row["office"],
        "student_id": row["student_id"],
    }
    token = create_token(user_info)
    return {"token": token, "token_type": "bearer", "user": user_info}


# ---------------------------------------------------------------------------
# Tickets / Requests (UC-01 to UC-09)
# ---------------------------------------------------------------------------
@app.get("/api/requests")
def list_requests(
    status: Optional[str] = Query(default=None),
    office: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    user: dict[str, Any] = Depends(get_current_user),
):
    clauses = ["1=1"]
    params: list[Any] = []

    if user["role"] == "student":
        clauses.append("r.student_email = ?")
        params.append(user["email"])
    elif user["role"] == "staff":
        clauses.append("r.office = ?")
        params.append(user["office"])

    if status and status != "All":
        clauses.append("r.status = ?")
        params.append(status)
    if office and office != "All" and user["role"] in ("supervisor", "admin", "student"):
        clauses.append("r.office = ?")
        params.append(office)
    if category and category != "All":
        clauses.append("r.category = ?")
        params.append(category)
    if q:
        like = f"%{q.strip()}%"
        clauses.append("(r.ticket_id LIKE ? OR r.subject LIKE ? OR r.student_name LIKE ? OR r.student_email LIKE ?)")
        params.extend([like, like, like, like])

    sql = f"""
        SELECT r.* FROM requests r
        WHERE {' AND '.join(clauses)}
        ORDER BY r.created_at DESC
    """
    with get_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
        fb_rows = conn.execute("SELECT * FROM feedback").fetchall()
        fb_map = {f["ticket_id"]: f for f in fb_rows}

    return {"requests": [serialize_ticket(r, fb_map.get(r["ticket_id"])) for r in rows]}


@app.post("/api/requests")
async def create_request(
    category: str = Form(...),
    subject: str = Form(...),
    description: str = Form(...),
    priority: str = Form("Medium"),
    attachment: Optional[UploadFile] = File(default=None),
    user: dict[str, Any] = Depends(require_roles("student")),
):
    """UC-01: Submit a new support request with automatic office routing and optional secure file upload."""
    category = category.strip()
    subject = subject.strip()
    description = description.strip()
    priority = priority.strip() if priority.strip() in VALID_PRIORITIES else "Medium"

    if category not in CATEGORIES:
        raise HTTPException(status_code=400, detail="Invalid request category.")
    if len(subject) < 3 or len(subject) > 180:
        raise HTTPException(status_code=400, detail="Subject must be between 3 and 180 characters.")
    if len(description) < 5 or len(description) > 3000:
        raise HTTPException(status_code=400, detail="Description must be between 5 and 3000 characters.")

    office = CATEGORIES[category]["office"]

    att_name: Optional[str] = None
    att_stored: Optional[str] = None
    att_mime: Optional[str] = None
    att_size: Optional[int] = None

    if attachment and attachment.filename:
        safe_orig = sanitize_filename(attachment.filename)
        ext = Path(safe_orig).suffix.lower()
        if ext not in ALLOWED_EXTENSIONS:
            raise HTTPException(
                status_code=400,
                detail=f"File type '{ext or 'unknown'}' not allowed. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
            )
        content = await attachment.read()
        if len(content) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=400, detail="Attachment exceeds 5 MB limit.")
        if len(content) > 0:
            UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
            att_stored = f"{uuid.uuid4().hex}{ext}"
            dest = (UPLOAD_DIR / att_stored).resolve()
            if not dest.is_relative_to(UPLOAD_DIR.resolve()):
                raise HTTPException(status_code=400, detail="Invalid upload path detected.")
            dest.write_bytes(content)
            att_name = safe_orig
            att_mime = attachment.content_type or mimetypes.guess_type(safe_orig)[0] or "application/octet-stream"
            att_size = len(content)

    now = utc_now()
    with get_conn() as conn:
        sla_row = conn.execute("SELECT sla_hours FROM sla_policies WHERE office = ?", (office,)).fetchone()
        sla_hours = sla_row["sla_hours"] if sla_row else DEFAULT_SLA_HOURS.get(office, 48)
        deadline = now + timedelta(hours=sla_hours)
        ticket_id = generate_ticket_id(conn)

        conn.execute(
            """
            INSERT INTO requests (
                ticket_id, student_id_fk, student_email, student_name, student_code,
                category, office, priority, subject, description, status,
                attachment_name, attachment_stored, attachment_mime, attachment_size,
                sla_hours, sla_deadline, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ticket_id, user["id"], user["email"], user["name"], user.get("student_id"),
                category, office, priority, subject, description,
                att_name, att_stored, att_mime, att_size,
                sla_hours, deadline.isoformat(), now.isoformat(), now.isoformat(),
            ),
        )
        log_audit(conn, ticket_id, user["email"], user["role"], "CREATED", f"Submitted & routed to {office} (SLA {sla_hours}h)")
        create_notification(
            conn, user["email"], ticket_id, "EMAIL+SMS",
            f"Ticket {ticket_id} Received",
            f"Your request '{subject}' was routed to {office}. SLA target: {sla_hours} hours.",
        )
        staff_rows = conn.execute("SELECT email FROM users WHERE role = 'staff' AND office = ? AND is_active = 1", (office,)).fetchall()
        for sr in staff_rows:
            create_notification(
                conn, sr["email"], ticket_id, "EMAIL",
                f"New Ticket {ticket_id} in {office}",
                f"Student {user['name']} submitted '{subject}' ({priority}).",
            )
        created_row = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()

    return {"ticket": serialize_ticket(created_row)}


@app.get("/api/requests/{ticket_id}")
def get_request_detail(ticket_id: str, user: dict[str, Any] = Depends(get_current_user)):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Ticket not found.")
        if not can_access_ticket(user, row):
            raise HTTPException(status_code=403, detail="Forbidden: you cannot access this ticket.")
        replies = conn.execute(
            "SELECT id, ticket_id, sender_email, sender_name, sender_role, message, created_at FROM replies WHERE ticket_id = ? ORDER BY created_at ASC",
            (ticket_id,),
        ).fetchall()
        audits = conn.execute(
            "SELECT id, actor_email, actor_role, action, details, created_at FROM audit_logs WHERE ticket_id = ? ORDER BY created_at ASC",
            (ticket_id,),
        ).fetchall()
        fb = conn.execute("SELECT * FROM feedback WHERE ticket_id = ?", (ticket_id,)).fetchone()

    return {
        "ticket": serialize_ticket(row, fb),
        "replies": [dict(r) for r in replies],
        "audit_logs": [dict(a) for a in audits],
    }


@app.get("/api/requests/{ticket_id}/attachment")
def download_attachment(ticket_id: str, user: dict[str, Any] = Depends(get_current_user)):
    """Secure attachment download with strict RBAC and Path Traversal prevention."""
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Ticket not found.")
    if not can_access_ticket(user, row):
        raise HTTPException(status_code=403, detail="Forbidden: you cannot access this attachment.")
    stored_name = row["attachment_stored"]
    if not stored_name:
        raise HTTPException(status_code=404, detail="No attachment on this ticket.")

    safe_stored = os.path.basename(stored_name)
    file_path = (UPLOAD_DIR / safe_stored).resolve()
    if not file_path.is_relative_to(UPLOAD_DIR.resolve()) or not file_path.exists():
        raise HTTPException(status_code=404, detail="Attachment file is unavailable on server.")

    download_name = sanitize_filename(row["attachment_name"] or safe_stored)
    return FileResponse(
        path=str(file_path),
        media_type=row["attachment_mime"] or "application/octet-stream",
        filename=download_name,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": f'attachment; filename="{download_name}"',
        },
    )


@app.post("/api/requests/{ticket_id}/process")
def process_request(
    ticket_id: str,
    body: ProcessBody,
    user: dict[str, Any] = Depends(require_roles("staff", "supervisor", "admin")),
):
    """UC-03 & UC-09: Update ticket status, official response, and optionally run SIS Verification."""
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Ticket not found.")
        if user["role"] == "staff" and row["office"] != user["office"]:
            raise HTTPException(status_code=403, detail="Forbidden: ticket belongs to another office.")

        updates: list[str] = []
        params: list[Any] = []
        now_iso = iso_now()

        if body.verify_sis:
            stu_code = row["student_code"] or row["student_email"].split("@")[0]
            sis_info = MOCK_SIS_RECORDS.get(
                stu_code,
                {
                    "student_id": stu_code,
                    "full_name": row["student_name"],
                    "faculty": "Computer Science & Information Technology",
                    "level": 2,
                    "enrollment_status": "Active",
                    "financial_hold": False,
                },
            )
            updates.extend(["sis_verified = 1", "sis_snapshot = ?"])
            params.append(json.dumps(sis_info))
            log_audit(conn, ticket_id, user["email"], user["role"], "SIS_VERIFIED", f"SIS record verified for ID {stu_code} (Status: {sis_info.get('enrollment_status')})")

        new_status = row["status"]
        if body.status:
            if body.status not in VALID_STATUSES:
                raise HTTPException(status_code=400, detail="Invalid status.")
            new_status = body.status
            updates.append("status = ?")
            params.append(new_status)
            if new_status == "Closed":
                updates.append("resolved_at = ?")
                params.append(now_iso)
            log_audit(conn, ticket_id, user["email"], user["role"], "STATUS_UPDATE", f"Status changed to {new_status}")

        if body.official_response is not None and body.official_response.strip():
            updates.append("official_response = ?")
            params.append(body.official_response.strip())
            log_audit(conn, ticket_id, user["email"], user["role"], "OFFICIAL_RESPONSE", "Official office response updated.")

        updates.extend(["assigned_staff_email = ?", "updated_at = ?"])
        params.extend([user["email"], now_iso, ticket_id])

        conn.execute(f"UPDATE requests SET {', '.join(updates)} WHERE ticket_id = ?", params)

        create_notification(
            conn, row["student_email"], ticket_id, "EMAIL+SMS",
            f"Ticket {ticket_id} Updated ({new_status})",
            f"{user['name']} updated your request '{row['subject']}'. Status: {new_status}.",
        )
        updated = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
        fb = conn.execute("SELECT * FROM feedback WHERE ticket_id = ?", (ticket_id,)).fetchone()

    return {"ticket": serialize_ticket(updated, fb)}


@app.post("/api/requests/{ticket_id}/reply")
def add_reply(
    ticket_id: str,
    body: ReplyBody,
    user: dict[str, Any] = Depends(get_current_user),
):
    """UC-04: Two-way ticket replies between student and university staff."""
    msg = body.message.strip()
    if not msg:
        raise HTTPException(status_code=400, detail="Reply message cannot be empty.")

    with get_conn() as conn:
        row = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Ticket not found.")
        if not can_access_ticket(user, row):
            raise HTTPException(status_code=403, detail="Forbidden: cannot reply to this ticket.")

        now_iso = iso_now()
        conn.execute(
            "INSERT INTO replies (ticket_id, sender_email, sender_name, sender_role, message, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (ticket_id, user["email"], user["name"], user["role"], msg, now_iso),
        )
        conn.execute("UPDATE requests SET updated_at = ? WHERE ticket_id = ?", (now_iso, ticket_id))
        log_audit(conn, ticket_id, user["email"], user["role"], "REPLY_ADDED", msg[:120])

        # Notify the other party
        if user["role"] == "student":
            target = row["assigned_staff_email"]
            if target:
                create_notification(conn, target, ticket_id, "EMAIL", f"New Reply on {ticket_id}", f"{user['name']} replied: {msg[:100]}")
        else:
            create_notification(conn, row["student_email"], ticket_id, "EMAIL+SMS", f"New Reply on {ticket_id}", f"{user['name']} replied: {msg[:100]}")

        replies = conn.execute(
            "SELECT id, ticket_id, sender_email, sender_name, sender_role, message, created_at FROM replies WHERE ticket_id = ? ORDER BY created_at ASC",
            (ticket_id,),
        ).fetchall()

    return {"replies": [dict(r) for r in replies]}


@app.post("/api/requests/{ticket_id}/rate")
def rate_ticket(
    ticket_id: str,
    body: RateBody,
    user: dict[str, Any] = Depends(require_roles("student")),
):
    """UC-05: Student submits 1-5 star rating on a Closed ticket."""
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Ticket not found.")
        if row["student_email"] != user["email"]:
            raise HTTPException(status_code=403, detail="Forbidden: you can only rate your own tickets.")
        if row["status"] != "Closed":
            raise HTTPException(status_code=400, detail="Only Closed tickets can be rated.")

        now_iso = iso_now()
        conn.execute(
            """
            INSERT INTO feedback (ticket_id, student_email, rating, comment, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(ticket_id) DO UPDATE SET rating = excluded.rating, comment = excluded.comment, created_at = excluded.created_at
            """,
            (ticket_id, user["email"], body.rating, (body.comment or "").strip(), now_iso),
        )
        log_audit(conn, ticket_id, user["email"], "student", "RATED", f"Service rated {body.rating}/5")
        fb = conn.execute("SELECT * FROM feedback WHERE ticket_id = ?", (ticket_id,)).fetchone()

    return {"feedback": dict(fb)}


# ---------------------------------------------------------------------------
# Escalation & Supervisor Controls (UC-06)
# ---------------------------------------------------------------------------
@app.post("/api/requests/{ticket_id}/simulate-overdue")
def simulate_overdue(
    ticket_id: str,
    user: dict[str, Any] = Depends(require_roles("supervisor", "admin")),
):
    """Demo helper: shift SLA deadline into the past so auto-escalation can be tested live."""
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Ticket not found.")
        if row["status"] == "Closed":
            raise HTTPException(status_code=400, detail="Cannot mark a Closed ticket overdue.")
        past_deadline = (utc_now() - timedelta(hours=5)).isoformat()
        conn.execute("UPDATE requests SET sla_deadline = ?, updated_at = ? WHERE ticket_id = ?", (past_deadline, iso_now(), ticket_id))
        log_audit(conn, ticket_id, user["email"], user["role"], "SIMULATE_OVERDUE", "SLA deadline moved to 5h ago for testing.")
        updated = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
    return {"ticket": serialize_ticket(updated)}


@app.post("/api/escalations/run-check")
def run_escalation_check(user: dict[str, Any] = Depends(require_roles("supervisor", "admin"))):
    """UC-06: Detect all overdue Open/In Progress tickets and escalate them to Supervisor."""
    now = utc_now()
    now_iso = now.isoformat()
    escalated_ids: list[str] = []

    with get_conn() as conn:
        candidates = conn.execute("SELECT * FROM requests WHERE status IN ('Open', 'In Progress')").fetchall()
        for row in candidates:
            try:
                deadline = datetime.fromisoformat(row["sla_deadline"])
            except Exception:
                continue
            if now > deadline:
                reason = f"SLA deadline ({row['sla_hours']}h) exceeded automatically detected."
                conn.execute(
                    """
                    UPDATE requests
                    SET status = 'Escalated', escalated_at = ?, escalation_reason = ?, updated_at = ?
                    WHERE ticket_id = ?
                    """,
                    (now_iso, reason, now_iso, row["ticket_id"]),
                )
                log_audit(conn, row["ticket_id"], user["email"], user["role"], "AUTO_ESCALATED", reason)
                create_notification(
                    conn, "supervisor@ecu.edu.eg", row["ticket_id"], "EMAIL+SMS",
                    f"Escalated: {row['ticket_id']}",
                    f"Ticket '{row['subject']}' ({row['office']}) breached its {row['sla_hours']}h SLA.",
                )
                create_notification(
                    conn, row["student_email"], row["ticket_id"], "EMAIL+SMS",
                    f"Request {row['ticket_id']} Escalated",
                    "Your request exceeded target response time and has been escalated to the supervisor for priority handling.",
                )
                escalated_ids.append(row["ticket_id"])

    return {"escalated_count": len(escalated_ids), "escalated_ticket_ids": escalated_ids, "checked_at": now_iso}


@app.post("/api/requests/{ticket_id}/decision")
def supervisor_decision(
    ticket_id: str,
    body: DecisionBody,
    user: dict[str, Any] = Depends(require_roles("supervisor", "admin")),
):
    """Supervisor action on escalated or flagged tickets."""
    note = body.decision_note.strip()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Ticket not found.")

        now_iso = iso_now()
        if body.action == "approve_close":
            conn.execute(
                """
                UPDATE requests
                SET status = 'Closed', supervisor_decision = ?, official_response = COALESCE(NULLIF(official_response, ''), ?),
                    resolved_at = ?, updated_at = ?
                WHERE ticket_id = ?
                """,
                (note, note, now_iso, now_iso, ticket_id),
            )
            audit_detail = f"Supervisor closed ticket: {note}"
            new_status = "Closed"
        elif body.action == "reassign":
            if not body.target_office or body.target_office not in OFFICES:
                raise HTTPException(status_code=400, detail="Valid target_office is required for reassignment.")
            sla_row = conn.execute("SELECT sla_hours FROM sla_policies WHERE office = ?", (body.target_office,)).fetchone()
            sla_h = sla_row["sla_hours"] if sla_row else DEFAULT_SLA_HOURS[body.target_office]
            new_deadline = (utc_now() + timedelta(hours=sla_h)).isoformat()
            conn.execute(
                """
                UPDATE requests
                SET office = ?, status = 'In Progress', supervisor_decision = ?, assigned_staff_email = NULL,
                    sla_hours = ?, sla_deadline = ?, updated_at = ?
                WHERE ticket_id = ?
                """,
                (body.target_office, note, sla_h, new_deadline, now_iso, ticket_id),
            )
            audit_detail = f"Reassigned to {body.target_office}: {note}"
            new_status = "In Progress"
        elif body.action == "return_in_progress":
            conn.execute(
                """
                UPDATE requests
                SET status = 'In Progress', supervisor_decision = ?, updated_at = ?
                WHERE ticket_id = ?
                """,
                (note, now_iso, ticket_id),
            )
            audit_detail = f"Returned to In Progress with directive: {note}"
            new_status = "In Progress"
        else:
            raise HTTPException(status_code=400, detail="Invalid decision action.")

        log_audit(conn, ticket_id, user["email"], user["role"], "SUPERVISOR_DECISION", audit_detail)
        create_notification(
            conn, row["student_email"], ticket_id, "EMAIL+SMS",
            f"Supervisor Update on {ticket_id} ({new_status})",
            f"Supervisor ({user['name']}) recorded a decision: {note}",
        )
        updated = conn.execute("SELECT * FROM requests WHERE ticket_id = ?", (ticket_id,)).fetchone()
        fb = conn.execute("SELECT * FROM feedback WHERE ticket_id = ?", (ticket_id,)).fetchone()

    return {"ticket": serialize_ticket(updated, fb)}


# ---------------------------------------------------------------------------
# Analytical Reports (UC-07)
# ---------------------------------------------------------------------------
@app.get("/api/reports")
def get_reports(
    office: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    user: dict[str, Any] = Depends(require_roles("supervisor", "admin")),
):
    clauses = ["1=1"]
    params: list[Any] = []
    if office and office != "All":
        clauses.append("office = ?")
        params.append(office)
    if status and status != "All":
        clauses.append("status = ?")
        params.append(status)
    if category and category != "All":
        clauses.append("category = ?")
        params.append(category)
    if date_from:
        clauses.append("substr(created_at, 1, 10) >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("substr(created_at, 1, 10) <= ?")
        params.append(date_to)

    with get_conn() as conn:
        rows = conn.execute(f"SELECT * FROM requests WHERE {' AND '.join(clauses)}", params).fetchall()
        tids = [r["ticket_id"] for r in rows]
        ratings: list[int] = []
        if tids:
            placeholders = ",".join("?" for _ in tids)
            fb_rows = conn.execute(f"SELECT rating FROM feedback WHERE ticket_id IN ({placeholders})", tids).fetchall()
            ratings = [f["rating"] for f in fb_rows]

    total = len(rows)
    by_status = {s: 0 for s in ["Open", "In Progress", "Closed", "Escalated"]}
    by_office: dict[str, int] = {o: 0 for o in OFFICES}
    by_category: dict[str, int] = {}
    resolution_hours: list[float] = []
    sla_met_count = 0
    closed_count = 0
    overdue_active_count = 0
    now = utc_now()

    for r in rows:
        st = r["status"]
        by_status[st] = by_status.get(st, 0) + 1
        by_office[r["office"]] = by_office.get(r["office"], 0) + 1
        by_category[r["category"]] = by_category.get(r["category"], 0) + 1

        try:
            created_dt = datetime.fromisoformat(r["created_at"])
            deadline_dt = datetime.fromisoformat(r["sla_deadline"])
        except Exception:
            created_dt = None
            deadline_dt = None

        if st == "Closed" and r["resolved_at"] and created_dt:
            closed_count += 1
            try:
                resolved_dt = datetime.fromisoformat(r["resolved_at"])
                diff_h = max(0.0, (resolved_dt - created_dt).total_seconds() / 3600)
                resolution_hours.append(diff_h)
                if deadline_dt and resolved_dt <= deadline_dt:
                    sla_met_count += 1
            except Exception:
                pass
        elif st in ("Open", "In Progress") and deadline_dt and now > deadline_dt:
            overdue_active_count += 1

    avg_resolution_hours = round(sum(resolution_hours) / len(resolution_hours), 2) if resolution_hours else 0.0
    sla_compliance_pct = round((sla_met_count / closed_count) * 100, 1) if closed_count else 100.0
    avg_rating = round(sum(ratings) / len(ratings), 2) if ratings else 0.0

    return {
        "filters": {
            "office": office or "All",
            "status": status or "All",
            "category": category or "All",
            "date_from": date_from,
            "date_to": date_to,
        },
        "kpis": {
            "total_requests": total,
            "open_requests": by_status.get("Open", 0),
            "in_progress_requests": by_status.get("In Progress", 0),
            "closed_requests": closed_count,
            "escalated_requests": by_status.get("Escalated", 0),
            "overdue_active": overdue_active_count,
            "avg_resolution_hours": avg_resolution_hours,
            "sla_compliance_pct": sla_compliance_pct,
            "avg_rating": avg_rating,
            "ratings_count": len(ratings),
        },
        "by_status": by_status,
        "by_office": by_office,
        "by_category": by_category,
    }


# ---------------------------------------------------------------------------
# Notifications (UC-08)
# ---------------------------------------------------------------------------
@app.get("/api/notifications")
def get_notifications(user: dict[str, Any] = Depends(get_current_user)):
    with get_conn() as conn:
        if user["role"] in ("supervisor", "admin"):
            rows = conn.execute(
                "SELECT * FROM notifications ORDER BY created_at DESC LIMIT 80"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM notifications WHERE recipient_email = ? ORDER BY created_at DESC LIMIT 50",
                (user["email"],),
            ).fetchall()
    return {"notifications": [dict(r) for r in rows]}


# ---------------------------------------------------------------------------
# Admin Routes
# ---------------------------------------------------------------------------
@app.get("/api/admin/overview")
def admin_overview(user: dict[str, Any] = Depends(require_roles("admin"))):
    with get_conn() as conn:
        users_total = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        users_active = conn.execute("SELECT COUNT(*) AS c FROM users WHERE is_active = 1").fetchone()["c"]
        req_total = conn.execute("SELECT COUNT(*) AS c FROM requests").fetchone()["c"]
        req_escalated = conn.execute("SELECT COUNT(*) AS c FROM requests WHERE status = 'Escalated'").fetchone()["c"]
        notif_total = conn.execute("SELECT COUNT(*) AS c FROM notifications").fetchone()["c"]
        sla_rows = conn.execute("SELECT office, sla_hours, updated_at FROM sla_policies ORDER BY office ASC").fetchall()
        recent_audit = conn.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 25").fetchall()

    return {
        "stats": {
            "total_users": users_total,
            "active_users": users_active,
            "total_requests": req_total,
            "escalated_requests": req_escalated,
            "notifications_sent": notif_total,
        },
        "sla_policies": [dict(r) for r in sla_rows],
        "recent_audit": [dict(a) for a in recent_audit],
    }


@app.get("/api/admin/users")
def admin_list_users(user: dict[str, Any] = Depends(require_roles("admin"))):
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, email, name, role, office, student_id, is_active, created_at FROM users ORDER BY role, id"
        ).fetchall()
    return {"users": [dict(r) for r in rows]}


@app.post("/api/admin/users")
def admin_create_user(body: CreateUserBody, user: dict[str, Any] = Depends(require_roles("admin"))):
    email = body.email.strip().lower()
    role = body.role.strip().lower()
    if role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail="Invalid role.")
    if role == "staff" and body.office not in OFFICES:
        raise HTTPException(status_code=400, detail="Staff accounts require a valid office.")
    if "@" not in email:
        raise HTTPException(status_code=400, detail="Invalid email address.")

    pw_hash = hash_password(body.password)
    office_val = body.office if role == "staff" else ("All" if role in ("supervisor", "admin") else None)
    now_iso = iso_now()

    try:
        with get_conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO users (email, name, password_hash, role, office, student_id, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (email, body.name.strip(), pw_hash, role, office_val, (body.student_id or "").strip() or None, now_iso),
            )
            uid = cur.lastrowid
            log_audit(conn, None, user["email"], "admin", "USER_CREATED", f"Created {role} user {email}")
            created = conn.execute(
                "SELECT id, email, name, role, office, student_id, is_active, created_at FROM users WHERE id = ?",
                (uid,),
            ).fetchone()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Email address already exists.")

    return {"user": dict(created)}


@app.post("/api/admin/users/{uid}/toggle")
def admin_toggle_user(uid: int, user: dict[str, Any] = Depends(require_roles("admin"))):
    if uid == user["id"]:
        raise HTTPException(status_code=400, detail="You cannot deactivate your own admin account.")
    with get_conn() as conn:
        row = conn.execute("SELECT id, email, is_active FROM users WHERE id = ?", (uid,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found.")
        new_state = 0 if row["is_active"] else 1
        conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_state, uid))
        log_audit(
            conn, None, user["email"], "admin",
            "USER_TOGGLED", f"User {row['email']} active={bool(new_state)}",
        )
        updated = conn.execute(
            "SELECT id, email, name, role, office, student_id, is_active, created_at FROM users WHERE id = ?",
            (uid,),
        ).fetchone()
    return {"user": dict(updated)}


@app.put("/api/admin/sla/{office}")
@app.post("/api/admin/sla/{office}")
@app.patch("/api/admin/sla/{office}")
def admin_update_sla(office: str, body: UpdateSlaBody, user: dict[str, Any] = Depends(require_roles("admin"))):
    if office not in OFFICES:
        raise HTTPException(status_code=400, detail="Invalid office name.")
    now_iso = iso_now()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO sla_policies (office, sla_hours, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(office) DO UPDATE SET sla_hours = excluded.sla_hours, updated_at = excluded.updated_at
            """,
            (office, body.sla_hours, now_iso),
        )
        log_audit(conn, None, user["email"], "admin", "SLA_UPDATED", f"{office} SLA set to {body.sla_hours}h")
    return {"office": office, "sla_hours": body.sla_hours, "updated_at": now_iso}
