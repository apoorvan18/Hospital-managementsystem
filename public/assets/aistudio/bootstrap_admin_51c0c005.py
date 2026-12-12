import getpass
import mysql.connector
from werkzeug.security import generate_password_hash
from app import DB_CONFIG

name = input("Admin full name: ").strip()
email = input("Admin email: ").strip().lower()
password = getpass.getpass("Admin password (10+ characters): ")
if not name or len(password) < 10:
    raise SystemExit("Name is required and password must be at least 10 characters.")
conn = mysql.connector.connect(**DB_CONFIG)
try:
    cur = conn.cursor()
    cur.execute("SELECT role_id FROM roles WHERE role_name='ADMIN'")
    role_id = cur.fetchone()[0]
    cur.execute("INSERT INTO users (role_id,full_name,email,password_hash) VALUES (%s,%s,%s,%s)",
                (role_id, name, email, generate_password_hash(password)))
    conn.commit()
    print("Admin account created. Sign in at /login.html")
finally:
    conn.close()
