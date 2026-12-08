# ECU Customer Service Management System (CSMS)
**Egyptian Chinese University (ECU) — Faculty of Computers and Information Systems**  
**Course:** System Analysis and Design `[INF 2101]`  
**Case Organization:** Student Support Services — ECU  

---

## Overview
A full-stack implementation of the **Customer Service Management System (CSMS)** built with **FastAPI**, **SQLite**, and a responsive **HTML/CSS/JS** interface supporting Arabic (`RTL`) and English (`LTR`).

### Implemented Use Cases & Data Stores
- **UC-01 & UC-09:** Student request submission with real file attachments (`PDF/Images`) and automated verification against the Student Information System (SIS).
- **UC-02:** Real-time ticket tracking with full audit timeline.
- **UC-03:** Office staff queue processing, status updates, inter-office transfers, and ticket closure.
- **UC-04:** Automated SLA deadline monitoring and escalation to the Supervisor.
- **UC-05:** Post-closure student service rating and feedback (`D3: Feedback & Ratings`).
- **UC-06:** Supervisor KPI dashboard and office performance reports.
- **UC-07 & NFR 3.3:** System Administrator user/role management (`D2: Users & Roles`), SHA-256 password hashing, SLA configuration, and security Audit Trail.
- **UC-08:** Automated Email/SMS notification gateway log.

---

## Local Setup & Running
```bash
pip install -r requirements.txt
uvicorn main:app --reload
```
Open `http://127.0.0.1:8000` in your browser (Swagger API docs available at `http://127.0.0.1:8000/docs`).

---

## Test Accounts (Password for all: `1234`)
| Role | ID | Email | Office |
| :--- | :--- | :--- | :--- |
| Student 1 | `692500772` | `692500772@ecu.edu.eg` | FCIS |
| Student 2 | `692501049` | `692501049@ecu.edu.eg` | FCIS |
| Office Staff | `STF-01` | `registrar@ecu.edu.eg` | Registrar |
| Office Staff | `STF-02` | `finance@ecu.edu.eg` | Finance |
| Office Staff | `STF-03` | `exams@ecu.edu.eg` | Exams |
| Office Staff | `STF-04` | `it@ecu.edu.eg` | IT |
| Supervisor | `SUP-01` | `supervisor@ecu.edu.eg` | Supervision |
| System Admin | `ADM-01` | `admin@ecu.edu.eg` | IT Admin |
