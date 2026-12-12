HMS HTML/CSS frontend

Files:
- login.html: common login page with role-based redirection
- registration.html: patient registration form
- admin_dashboard.html, doctor_dashboard.html, patient_dashboard.html, receptionist_dashboard.html
- css/style.css: shared responsive styling

Backend integration:
- Login calls POST http://127.0.0.1:5000/api/auth/login and expects {token, user:{role,...}}.
- Patient registration calls POST /api/auth/register-patient.
  IMPORTANT: add/confirm this public endpoint in Flask. It must create PATIENT accounts only,
  hash passwords, validate input, and reject role changes. Do not expose the staff user-creation endpoint.
- Change API_BASE in login.html and registration.html if your Flask server uses another address.
- Serve these files from your frontend server; do not open them as file:// URLs.
- Dashboard pages are starter interfaces, not complete operational modules.
