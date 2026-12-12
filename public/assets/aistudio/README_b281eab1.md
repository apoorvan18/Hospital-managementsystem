# Compact integrated Hospital Management System

## Stack
- Frontend: HTML, CSS, JavaScript (`static/`)
- Backend: Python Flask (`app.py`)
- Database: MySQL 8 (`database.sql`)

## Run
1. Create a MySQL database and import `database.sql`.
2. Create a virtual environment and run `pip install -r requirements.txt`.
3. Copy `.env.example` to `.env`; set a long random `JWT_SECRET` and your MySQL credentials.
4. Start with `python app.py` (append the standard Flask development entry point below if your source app does not include one).
5. Create the first administrator with `python bootstrap_admin.py`.
6. Open `http://127.0.0.1:5000/`. The frontend and API are same-origin; no CORS setup is needed.

## Roles
- Patients can self-register at `registration.html`. Registration always creates only a PATIENT role.
- Admin creates Doctor and Receptionist accounts.
- One login page sends each role to its own dashboard URL. The shared dashboard code displays role-specific actions.

## First admin
The schema creates the four roles but no default admin. Run `python bootstrap_admin.py` once from the project folder. Admin creation is local-only; never expose public admin registration.

## Notes
This is a compact academic project starter, not production-ready clinical software. Use HTTPS, secure cookies or a hardened token strategy, CSRF protections where applicable, rate limiting, audit logging, backups, restore tests, privacy controls, migrations and automated tests before real deployment. Test every workflow with a non-production database.
