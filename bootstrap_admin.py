import os
import getpass
import mysql.connector
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

load_dotenv()

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "3306")),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", ""),
    "database": os.getenv("DB_NAME", "hms"),
    "autocommit": False,
}

name = input("Admin full name: ").strip()
email = input("Admin email: ").strip().lower()
password = getpass.getpass("Admin password (10+ characters): ")
if not name or not email or len(password) < 10:
    raise SystemExit("Name, email are required and password must be at least 10 characters.")
conn = mysql.connector.connect(**DB_CONFIG)
try:
    cur = conn.cursor()
    cur.execute("SELECT role_id FROM roles WHERE role_name='ADMIN'")
    role_id = cur.fetchone()[0]
    cur.execute("INSERT INTO users (role_id,full_name,email,password_hash) VALUES (%s,%s,%s,%s)",
                (role_id, name, email, generate_password_hash(password)))
    conn.commit()
    print("Admin account created. Sign in at /login.html")
except mysql.connector.IntegrityError:
    raise SystemExit("An account with that email already exists.")
finally:
    conn.close()
