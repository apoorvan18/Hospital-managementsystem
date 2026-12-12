# Integrated Hospital Management System (HMS)

## Stack
- **Frontend:** HTML, CSS, JavaScript (`static/`)
- **Backend (Python/MySQL):** Python Flask (`app.py`) + MySQL 8 (`database.sql`, `migrations.sql`)
- **Runtime Bridge in AI Studio:** Express + Node built-in SQLite (`server.ts`) mirroring all Flask endpoints and the MySQL schema so the full application runs out-of-the-box on port `3000`.

## Running with Python Flask + MySQL 8
1. Create the MySQL database and tables:
   ```bash
   mysql -u root -p < database.sql
   ```
   *(If upgrading an existing HMS database without losing records, run `mysql -u root -p < migrations.sql` instead.)*
2. Create a Python virtual environment and install dependencies:
   ```bash
   python -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```
3. Copy `.env.example` to `.env` and set a strong random `JWT_SECRET` and your MySQL credentials (`DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`).
4. Create the initial Admin user (or use the first-run Admin Setup on `/login.html` when no Admin exists):
   ```bash
   python bootstrap_admin.py
   ```
5. Start the Flask server:
   ```bash
   python app.py
   ```
6. Open `http://127.0.0.1:5000/` (same-origin frontend and API).

## Running in Node / AI Studio
1. `npm install`
2. `npm run dev` (starts `server.ts` on port `3000`) or `npm run build && npm start`
3. Open `/login.html`. If no Admin account exists yet, complete the **Initial Admin Setup** form on the login page.

## User Roles & Dashboards
- **Common Login (`login.html`):** Authenticates `ADMIN`, `DOCTOR`, `PATIENT`, and `RECEPTIONIST` through one form and redirects automatically based on the server-verified role:
  - `ADMIN` → `admin_dashboard.html`
  - `DOCTOR` → `doctor_dashboard.html`
  - `PATIENT` → `patient_dashboard.html`
  - `RECEPTIONIST` → `receptionist_dashboard.html`
- **Public Patient Registration (`registration.html`):** Creates `PATIENT` accounts only. Staff accounts (`DOCTOR`, `RECEPTIONIST`, `ADMIN`) can only be created by an authenticated `ADMIN`.
