import os
from datetime import datetime, date, timedelta
from uuid import uuid4
from functools import wraps
from contextlib import contextmanager

import jwt
import mysql.connector
from mysql.connector import Error
from flask import Flask, request, jsonify, g
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv

load_dotenv()
app = Flask(__name__, static_folder="static", static_url_path="")

@app.get("/")
def home():
    from flask import redirect
    return redirect("/login.html")
app.config["SECRET_KEY"] = os.getenv("JWT_SECRET", "")
if not app.config["SECRET_KEY"]:
    raise RuntimeError("Set JWT_SECRET in the environment before starting the API.")

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "3306")),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", ""),
    "database": os.getenv("DB_NAME", "hms"),
    "autocommit": False,
}

ROLES = {"ADMIN", "DOCTOR", "PATIENT", "RECEPTIONIST"}

@contextmanager
def db_cursor(dictionary=True):
    conn = mysql.connector.connect(**DB_CONFIG)
    cur = conn.cursor(dictionary=dictionary)
    try:
        yield conn, cur
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()
        conn.close()

def fail(message, status=400):
    return jsonify({"error": message}), status

def token_for(user):
    now = datetime.utcnow()
    payload = {
        "sub": str(user["user_id"]),
        "role": user["role_name"],
        "iat": now,
        "exp": now + timedelta(hours=8),
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")

def auth_required(*allowed_roles):
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return fail("Bearer token required.", 401)
            try:
                claims = jwt.decode(header[7:], app.config["SECRET_KEY"], algorithms=["HS256"])
                g.user_id = int(claims["sub"])
                g.role = claims["role"]
            except (jwt.InvalidTokenError, KeyError, ValueError):
                return fail("Invalid or expired token.", 401)
            if allowed_roles and g.role not in allowed_roles:
                return fail("You do not have permission to perform this action.", 403)
            return fn(*args, **kwargs)
        return wrapped
    return decorator

def get_json(*required):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, fail("Request body must be a JSON object.")
    missing = [key for key in required if data.get(key) in (None, "")]
    if missing:
        return None, fail("Missing required field(s): " + ", ".join(missing))
    return data, None

@app.get("/api/health")
def health():
    try:
        with db_cursor() as (_, cur):
            cur.execute("SELECT 1 AS ok")
            cur.fetchone()
        return jsonify({"status": "ok", "database": "connected"})
    except Error:
        return fail("Database connection failed.", 503)

@app.post("/api/auth/login")
def login():
    data, error = get_json("email", "password")
    if error: return error
    with db_cursor() as (_, cur):
        cur.execute("""
            SELECT u.user_id, u.full_name, u.email, u.password_hash, u.is_active,
                   r.role_name
            FROM users u JOIN roles r ON r.role_id = u.role_id
            WHERE u.email = %s
        """, (data["email"].strip().lower(),))
        user = cur.fetchone()
    if not user or not user["is_active"] or not check_password_hash(user["password_hash"], data["password"]):
        return fail("Invalid email or password.", 401)
    return jsonify({
        "token": token_for(user),
        "user": {"user_id": user["user_id"], "full_name": user["full_name"],
                 "email": user["email"], "role": user["role_name"]}
    })


@app.post("/api/auth/register-patient")
def register_patient():
    data, error = get_json("full_name", "email", "password")
    if error: return error
    if len(data["password"]) < 10: return fail("Password must contain at least 10 characters.")
    patient_number = "P" + uuid4().hex[:10].upper()
    try:
        with db_cursor() as (conn, cur):
            cur.execute("SELECT role_id FROM roles WHERE role_name='PATIENT'")
            role = cur.fetchone()
            cur.execute("INSERT INTO users (role_id,full_name,email,phone,password_hash) VALUES (%s,%s,%s,%s,%s)",
                (role["role_id"], data["full_name"].strip(), data["email"].strip().lower(), data.get("phone") or None, generate_password_hash(data["password"])))
            user_id = cur.lastrowid
            cur.execute("INSERT INTO patients (user_id,patient_number,date_of_birth,gender,blood_group,address) VALUES (%s,%s,%s,%s,%s,%s)",
                (user_id, patient_number, data.get("date_of_birth") or None, data.get("gender") or None, data.get("blood_group") or None, data.get("address") or None))
            patient_id = cur.lastrowid
            conn.commit()
    except mysql.connector.IntegrityError:
        return fail("That email or phone number is already registered.", 409)
    return jsonify({"patient_id": patient_id, "patient_number": patient_number, "message": "Registration successful. Please sign in."}), 201

@app.get("/api/auth/me")
@auth_required()
def me():
    with db_cursor() as (_, cur):
        cur.execute("""
            SELECT u.user_id, u.full_name, u.email, u.phone, r.role_name
            FROM users u JOIN roles r ON r.role_id=u.role_id WHERE u.user_id=%s
        """, (g.user_id,))
        user = cur.fetchone()
    if not user: return fail("User not found.", 404)
    return jsonify(user)

@app.post("/api/users")
@auth_required("ADMIN")
def create_user():
    data, error = get_json("role", "full_name", "email", "password")
    if error: return error
    role = data["role"].upper()
    if role not in ROLES: return fail("Role must be ADMIN, DOCTOR, PATIENT or RECEPTIONIST.")
    if len(data["password"]) < 10: return fail("Password must contain at least 10 characters.")
    with db_cursor() as (conn, cur):
        cur.execute("SELECT role_id FROM roles WHERE role_name=%s", (role,))
        role_row = cur.fetchone()
        if not role_row: return fail("Configured role not found.", 500)
        cur.execute("""
            INSERT INTO users (role_id, full_name, email, phone, password_hash)
            VALUES (%s,%s,%s,%s,%s)
        """, (role_row["role_id"], data["full_name"].strip(),
              data["email"].strip().lower(), data.get("phone"),
              generate_password_hash(data["password"])))
        user_id = cur.lastrowid
        conn.commit()
    return jsonify({"user_id": user_id, "role": role}), 201

@app.post("/api/patients")
@auth_required("ADMIN", "RECEPTIONIST")
def create_patient():
    data, error = get_json("full_name", "email", "password", "patient_number")
    if error: return error
    if len(data["password"]) < 10: return fail("Password must contain at least 10 characters.")
    with db_cursor() as (conn, cur):
        cur.execute("SELECT role_id FROM roles WHERE role_name='PATIENT'")
        role_id = cur.fetchone()["role_id"]
        cur.execute("""
            INSERT INTO users (role_id,full_name,email,phone,password_hash)
            VALUES (%s,%s,%s,%s,%s)
        """, (role_id, data["full_name"].strip(), data["email"].strip().lower(),
              data.get("phone") or None, generate_password_hash(data["password"])))
        user_id = cur.lastrowid
        cur.execute("""
            INSERT INTO patients
            (user_id,patient_number,date_of_birth,gender,blood_group,address,
             emergency_contact_name,emergency_contact_phone)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
        """, (user_id, data["patient_number"], data.get("date_of_birth"),
              data.get("gender"), data.get("blood_group"), data.get("address"),
              data.get("emergency_contact_name"), data.get("emergency_contact_phone")))
        patient_id = cur.lastrowid
        conn.commit()
    return jsonify({"patient_id": patient_id, "user_id": user_id}), 201

@app.get("/api/patients")
@auth_required("ADMIN", "DOCTOR", "RECEPTIONIST")
def list_patients():
    with db_cursor() as (_, cur):
        cur.execute("""
            SELECT p.patient_id,p.patient_number,u.full_name,u.email,u.phone,
                   p.date_of_birth,p.gender
            FROM patients p JOIN users u ON u.user_id=p.user_id
            ORDER BY u.full_name
        """)
        rows = cur.fetchall()
    return jsonify(rows)

@app.get("/api/doctors")
@auth_required()
def list_doctors():
    with db_cursor() as (_, cur):
        cur.execute("""
            SELECT d.doctor_id,u.full_name,d.specialization,d.qualification,
                   d.consultation_fee,d.is_available
            FROM doctors d JOIN users u ON u.user_id=d.user_id
            WHERE u.is_active=1 ORDER BY u.full_name
        """)
        rows = cur.fetchall()
    return jsonify(rows)

@app.post("/api/doctors")
@auth_required("ADMIN")
def create_doctor_profile():
    data, error = get_json("user_id", "specialization")
    if error: return error
    with db_cursor() as (conn, cur):
        cur.execute("""
            SELECT u.user_id FROM users u JOIN roles r ON r.role_id=u.role_id
            WHERE u.user_id=%s AND r.role_name='DOCTOR'
        """, (data["user_id"],))
        if not cur.fetchone(): return fail("user_id must belong to a DOCTOR user.")
        cur.execute("""
            INSERT INTO doctors (user_id,specialization,qualification,consultation_fee)
            VALUES (%s,%s,%s,%s)
        """, (data["user_id"], data["specialization"], data.get("qualification"),
              data.get("consultation_fee", 0)))
        doctor_id = cur.lastrowid
        conn.commit()
    return jsonify({"doctor_id": doctor_id}), 201

@app.post("/api/appointments")
@auth_required("ADMIN", "RECEPTIONIST", "PATIENT")
def book_appointment():
    data, error = get_json("patient_id", "doctor_id", "appointment_date", "start_time", "end_time")
    if error: return error
    try:
        appt_date = date.fromisoformat(data["appointment_date"])
        start = datetime.strptime(data["start_time"], "%H:%M").time()
        end = datetime.strptime(data["end_time"], "%H:%M").time()
        if end <= start: return fail("end_time must be later than start_time.")
        if appt_date < date.today(): return fail("Appointments cannot be booked in the past.")
    except ValueError:
        return fail("Use YYYY-MM-DD for date and HH:MM for times.")
    with db_cursor() as (conn, cur):
        conn.start_transaction()
        # A patient can only book their own patient profile.
        if g.role == "PATIENT":
            cur.execute("SELECT patient_id FROM patients WHERE user_id=%s", (g.user_id,))
            own = cur.fetchone()
            if not own or own["patient_id"] != int(data["patient_id"]):
                return fail("Patients may book appointments only for themselves.", 403)
        cur.execute("SELECT doctor_id FROM doctors WHERE doctor_id=%s AND is_available=1 FOR UPDATE",
                    (data["doctor_id"],))
        if not cur.fetchone(): return fail("Doctor not found or unavailable.", 404)
        cur.execute("""
            SELECT schedule_id FROM doctor_schedules
            WHERE doctor_id=%s AND day_of_week=%s AND is_active=1
              AND start_time <= %s AND end_time >= %s
            LIMIT 1
        """, (data["doctor_id"], appt_date.isoweekday(), start, end))
        if not cur.fetchone(): return fail("Requested time is outside the doctor's schedule.")
        cur.execute("""
            SELECT appointment_id FROM appointments
            WHERE doctor_id=%s AND appointment_date=%s
              AND status IN ('SCHEDULED','CONFIRMED')
              AND start_time < %s AND end_time > %s
            FOR UPDATE
        """, (data["doctor_id"], appt_date, end, start))
        if cur.fetchone(): return fail("Doctor already has an appointment during this time.")
        cur.execute("""
            SELECT appointment_id FROM appointments
            WHERE patient_id=%s AND appointment_date=%s
              AND status IN ('SCHEDULED','CONFIRMED')
              AND start_time < %s AND end_time > %s
            FOR UPDATE
        """, (data["patient_id"], appt_date, end, start))
        if cur.fetchone(): return fail("Patient already has an appointment during this time.")
        cur.execute("""
            INSERT INTO appointments
            (patient_id,doctor_id,booked_by_user_id,appointment_date,start_time,end_time,reason)
            VALUES (%s,%s,%s,%s,%s,%s,%s)
        """, (data["patient_id"], data["doctor_id"], g.user_id,
              appt_date, start, end, data.get("reason")))
        appointment_id = cur.lastrowid
        conn.commit()
    return jsonify({"appointment_id": appointment_id, "status": "SCHEDULED"}), 201

@app.get("/api/appointments")
@auth_required()
def list_appointments():
    with db_cursor() as (_, cur):
        base = """
            SELECT a.appointment_id,a.appointment_date,a.start_time,a.end_time,a.status,a.reason,
                   p.patient_id,pu.full_name AS patient_name,
                   d.doctor_id,du.full_name AS doctor_name
            FROM appointments a
            JOIN patients p ON p.patient_id=a.patient_id
            JOIN users pu ON pu.user_id=p.user_id
            JOIN doctors d ON d.doctor_id=a.doctor_id
            JOIN users du ON du.user_id=d.user_id
        """
        if g.role == "PATIENT":
            cur.execute("SELECT patient_id FROM patients WHERE user_id=%s", (g.user_id,))
            row = cur.fetchone()
            if not row: return jsonify([])
            cur.execute(base + " WHERE a.patient_id=%s ORDER BY a.appointment_date,a.start_time",
                        (row["patient_id"],))
        elif g.role == "DOCTOR":
            cur.execute("SELECT doctor_id FROM doctors WHERE user_id=%s", (g.user_id,))
            row = cur.fetchone()
            if not row: return jsonify([])
            cur.execute(base + " WHERE a.doctor_id=%s ORDER BY a.appointment_date,a.start_time",
                        (row["doctor_id"],))
        else:
            cur.execute(base + " ORDER BY a.appointment_date,a.start_time")
        rows = cur.fetchall()
    return jsonify(rows)

@app.patch("/api/appointments/<int:appointment_id>/status")
@auth_required("ADMIN", "DOCTOR", "RECEPTIONIST")
def update_appointment_status(appointment_id):
    data, error = get_json("status")
    if error: return error
    status = data["status"].upper()
    if status not in {"CONFIRMED", "COMPLETED", "CANCELLED", "NO_SHOW"}:
        return fail("Invalid appointment status.")
    with db_cursor() as (conn, cur):
        cur.execute("UPDATE appointments SET status=%s WHERE appointment_id=%s",
                    (status, appointment_id))
        if cur.rowcount == 0: return fail("Appointment not found.", 404)
        conn.commit()
    return jsonify({"appointment_id": appointment_id, "status": status})

@app.post("/api/medical-records")
@auth_required("DOCTOR")
def create_medical_record():
    data, error = get_json("patient_id", "diagnosis")
    if error: return error
    with db_cursor() as (conn, cur):
        cur.execute("SELECT doctor_id FROM doctors WHERE user_id=%s", (g.user_id,))
        doctor = cur.fetchone()
        if not doctor: return fail("Doctor profile not found.", 403)
        cur.execute("""
            INSERT INTO medical_records
            (patient_id,doctor_id,appointment_id,symptoms,diagnosis,treatment_notes,allergies,follow_up_date)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
        """, (data["patient_id"], doctor["doctor_id"], data.get("appointment_id"),
              data.get("symptoms"), data["diagnosis"], data.get("treatment_notes"),
              data.get("allergies"), data.get("follow_up_date")))
        record_id = cur.lastrowid
        conn.commit()
    return jsonify({"record_id": record_id}), 201

@app.get("/api/medical-records")
@auth_required("ADMIN", "DOCTOR", "PATIENT")
def list_medical_records():
    with db_cursor() as (_, cur):
        query = """
            SELECT mr.record_id,mr.patient_id,mr.doctor_id,mr.appointment_id,
                   mr.recorded_at,mr.symptoms,mr.diagnosis,mr.treatment_notes,
                   mr.allergies,mr.follow_up_date
            FROM medical_records mr
        """
        if g.role == "PATIENT":
            cur.execute("SELECT patient_id FROM patients WHERE user_id=%s", (g.user_id,))
            p = cur.fetchone()
            if not p: return jsonify([])
            cur.execute(query + " WHERE mr.patient_id=%s ORDER BY mr.recorded_at DESC", (p["patient_id"],))
        elif g.role == "DOCTOR":
            cur.execute("SELECT doctor_id FROM doctors WHERE user_id=%s", (g.user_id,))
            d = cur.fetchone()
            if not d: return jsonify([])
            cur.execute(query + " WHERE mr.doctor_id=%s ORDER BY mr.recorded_at DESC", (d["doctor_id"],))
        else:
            cur.execute(query + " ORDER BY mr.recorded_at DESC")
        rows = cur.fetchall()
    return jsonify(rows)

@app.post("/api/prescriptions")
@auth_required("DOCTOR")
def create_prescription():
    data, error = get_json("record_id", "items")
    if error: return error
    if not isinstance(data["items"], list) or not data["items"]:
        return fail("items must be a non-empty array.")
    with db_cursor() as (conn, cur):
        cur.execute("""
            SELECT mr.record_id FROM medical_records mr
            JOIN doctors d ON d.doctor_id=mr.doctor_id
            WHERE mr.record_id=%s AND d.user_id=%s
        """, (data["record_id"], g.user_id))
        if not cur.fetchone(): return fail("Medical record not found for this doctor.", 404)
        cur.execute("INSERT INTO prescriptions (record_id,instructions) VALUES (%s,%s)",
                    (data["record_id"], data.get("instructions")))
        prescription_id = cur.lastrowid
        for item in data["items"]:
            if not item.get("medicine_name"): return fail("Every prescription item needs medicine_name.")
            cur.execute("""
                INSERT INTO prescription_items
                (prescription_id,medicine_name,dosage,frequency,duration,quantity,notes)
                VALUES (%s,%s,%s,%s,%s,%s,%s)
            """, (prescription_id, item["medicine_name"], item.get("dosage"),
                  item.get("frequency"), item.get("duration"), item.get("quantity"), item.get("notes")))
        conn.commit()
    return jsonify({"prescription_id": prescription_id}), 201

@app.post("/api/invoices")
@auth_required("ADMIN", "RECEPTIONIST")
def create_invoice():
    data, error = get_json("patient_id", "invoice_number", "invoice_date", "total_amount")
    if error: return error
    try:
        total = float(data["total_amount"])
        subtotal = float(data.get("subtotal", total))
        discount = float(data.get("discount", 0))
        tax = float(data.get("tax", 0))
        if min(total, subtotal, discount, tax) < 0 or discount > subtotal:
            return fail("Invoice amounts are invalid.")
    except (TypeError, ValueError):
        return fail("Invoice amounts must be numeric.")
    with db_cursor() as (conn, cur):
        cur.execute("""
            INSERT INTO invoices
            (patient_id,appointment_id,invoice_number,invoice_date,due_date,
             subtotal,discount,tax,total_amount)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
        """, (data["patient_id"], data.get("appointment_id"), data["invoice_number"],
              data["invoice_date"], data.get("due_date"), subtotal, discount, tax, total))
        invoice_id = cur.lastrowid
        conn.commit()
    return jsonify({"invoice_id": invoice_id, "status": "UNPAID"}), 201

@app.post("/api/invoices/<int:invoice_id>/payments")
@auth_required("ADMIN", "RECEPTIONIST")
def record_payment(invoice_id):
    data, error = get_json("amount", "payment_method")
    if error: return error
    try:
        amount = float(data["amount"])
        if amount <= 0: return fail("Payment amount must be greater than zero.")
    except (TypeError, ValueError):
        return fail("Payment amount must be numeric.")
    method = data["payment_method"].upper()
    if method not in {"CASH", "CARD", "UPI", "BANK_TRANSFER", "OTHER"}:
        return fail("Invalid payment method.")
    with db_cursor() as (conn, cur):
        cur.execute("SELECT total_amount FROM invoices WHERE invoice_id=%s FOR UPDATE", (invoice_id,))
        invoice = cur.fetchone()
        if not invoice: return fail("Invoice not found.", 404)
        cur.execute("""
            SELECT COALESCE(SUM(amount),0) AS paid FROM payments
            WHERE invoice_id=%s AND status='SUCCESS'
        """, (invoice_id,))
        paid = float(cur.fetchone()["paid"])
        if paid + amount > float(invoice["total_amount"]):
            return fail("Payment exceeds the outstanding invoice balance.")
        cur.execute("""
            INSERT INTO payments (invoice_id,amount,payment_method,transaction_reference,
                                  status,received_by_user_id)
            VALUES (%s,%s,%s,%s,'SUCCESS',%s)
        """, (invoice_id, amount, method, data.get("transaction_reference"), g.user_id))
        payment_id = cur.lastrowid
        new_paid = paid + amount
        new_status = "PAID" if new_paid == float(invoice["total_amount"]) else "PARTIALLY_PAID"
        cur.execute("UPDATE invoices SET status=%s WHERE invoice_id=%s", (new_status, invoice_id))
        conn.commit()
    return jsonify({"payment_id": payment_id, "invoice_status": new_status}), 201

@app.errorhandler(404)
def not_found(_):
    return fail("API endpoint not found.", 404)

@app.errorhandler(500)
def server_error(_):
    return fail("Unexpected server error.", 500)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=False)
