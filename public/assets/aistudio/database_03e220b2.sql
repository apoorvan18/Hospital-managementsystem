-- Hospital Management System (HMS)
-- Database artifact based on the agreed 10-subagent / 15-round debate.
-- Target: MySQL 8.0+
-- Scope: Admin, Doctor, Patient, Receptionist; appointments, records,
-- prescriptions, billing, payments, validation, and auditability.

CREATE DATABASE IF NOT EXISTS hms
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;
USE hms;

-- 1. Roles: exactly the four roles agreed for this HMS.
CREATE TABLE roles (
    role_id TINYINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    role_name VARCHAR(20) NOT NULL UNIQUE,
    CONSTRAINT chk_role_name
      CHECK (role_name IN ('ADMIN', 'DOCTOR', 'PATIENT', 'RECEPTIONIST'))
) ENGINE=InnoDB;

INSERT INTO roles (role_name)
VALUES ('ADMIN'), ('DOCTOR'), ('PATIENT'), ('RECEPTIONIST');

-- 2. Shared login table. Store a strong password hash, never a plain password.
CREATE TABLE users (
    user_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    role_id TINYINT UNSIGNED NOT NULL,
    full_name VARCHAR(120) NOT NULL,
    email VARCHAR(254) NOT NULL UNIQUE,
    phone VARCHAR(20) UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
      ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_users_role FOREIGN KEY (role_id)
      REFERENCES roles(role_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- 3. Doctor and patient profile tables.
CREATE TABLE doctors (
    doctor_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL UNIQUE,
    specialization VARCHAR(100) NOT NULL,
    qualification VARCHAR(150),
    consultation_fee DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    is_available BOOLEAN NOT NULL DEFAULT TRUE,
    CONSTRAINT chk_doctor_fee CHECK (consultation_fee >= 0),
    CONSTRAINT fk_doctors_user FOREIGN KEY (user_id)
      REFERENCES users(user_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE patients (
    patient_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL UNIQUE,
    patient_number VARCHAR(30) NOT NULL UNIQUE,
    date_of_birth DATE,
    gender VARCHAR(20),
    blood_group VARCHAR(5),
    address VARCHAR(500),
    emergency_contact_name VARCHAR(120),
    emergency_contact_phone VARCHAR(20),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_patients_user FOREIGN KEY (user_id)
      REFERENCES users(user_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- 4. Doctor availability. A doctor cannot have overlapping identical slot rows.
CREATE TABLE doctor_schedules (
    schedule_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    doctor_id BIGINT UNSIGNED NOT NULL,
    day_of_week TINYINT UNSIGNED NOT NULL COMMENT '1=Monday ... 7=Sunday',
    start_time TIME NOT NULL,
    end_time TIME NOT NULL,
    slot_minutes SMALLINT UNSIGNED NOT NULL DEFAULT 30,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    CONSTRAINT chk_schedule_day CHECK (day_of_week BETWEEN 1 AND 7),
    CONSTRAINT chk_schedule_time CHECK (end_time > start_time),
    CONSTRAINT chk_slot_minutes CHECK (slot_minutes BETWEEN 5 AND 240),
    CONSTRAINT uq_doctor_schedule UNIQUE
      (doctor_id, day_of_week, start_time, end_time),
    CONSTRAINT fk_schedule_doctor FOREIGN KEY (doctor_id)
      REFERENCES doctors(doctor_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- 5. Appointments. Unique doctor/date/time prevents duplicate doctor bookings.
-- Application logic should also check schedule coverage and patient conflicts.
CREATE TABLE appointments (
    appointment_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    patient_id BIGINT UNSIGNED NOT NULL,
    doctor_id BIGINT UNSIGNED NOT NULL,
    booked_by_user_id BIGINT UNSIGNED,
    appointment_date DATE NOT NULL,
    start_time TIME NOT NULL,
    end_time TIME NOT NULL,
    status ENUM('SCHEDULED','CONFIRMED','COMPLETED','CANCELLED','NO_SHOW')
      NOT NULL DEFAULT 'SCHEDULED',
    reason VARCHAR(500),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
      ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT chk_appointment_time CHECK (end_time > start_time),
    CONSTRAINT uq_doctor_appointment_slot
      UNIQUE (doctor_id, appointment_date, start_time),
    CONSTRAINT fk_appointment_patient FOREIGN KEY (patient_id)
      REFERENCES patients(patient_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_appointment_doctor FOREIGN KEY (doctor_id)
      REFERENCES doctors(doctor_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_appointment_booker FOREIGN KEY (booked_by_user_id)
      REFERENCES users(user_id)
      ON UPDATE RESTRICT ON DELETE SET NULL,
    INDEX idx_appointments_patient_date (patient_id, appointment_date),
    INDEX idx_appointments_doctor_date (doctor_id, appointment_date),
    INDEX idx_appointments_status_date (status, appointment_date)
) ENGINE=InnoDB;

-- 6. Medical records linked to a patient and (optionally) an appointment.
CREATE TABLE medical_records (
    record_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    patient_id BIGINT UNSIGNED NOT NULL,
    doctor_id BIGINT UNSIGNED NOT NULL,
    appointment_id BIGINT UNSIGNED,
    recorded_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    symptoms TEXT,
    diagnosis TEXT,
    treatment_notes TEXT,
    allergies TEXT,
    follow_up_date DATE,
    CONSTRAINT fk_record_patient FOREIGN KEY (patient_id)
      REFERENCES patients(patient_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_record_doctor FOREIGN KEY (doctor_id)
      REFERENCES doctors(doctor_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_record_appointment FOREIGN KEY (appointment_id)
      REFERENCES appointments(appointment_id)
      ON UPDATE RESTRICT ON DELETE SET NULL,
    INDEX idx_records_patient_date (patient_id, recorded_at)
) ENGINE=InnoDB;

-- 7. Prescriptions and their medicine lines.
CREATE TABLE prescriptions (
    prescription_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    record_id BIGINT UNSIGNED NOT NULL,
    prescribed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    instructions TEXT,
    CONSTRAINT fk_prescription_record FOREIGN KEY (record_id)
      REFERENCES medical_records(record_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    INDEX idx_prescriptions_record (record_id)
) ENGINE=InnoDB;

CREATE TABLE prescription_items (
    prescription_item_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    prescription_id BIGINT UNSIGNED NOT NULL,
    medicine_name VARCHAR(150) NOT NULL,
    dosage VARCHAR(100),
    frequency VARCHAR(100),
    duration VARCHAR(100),
    quantity DECIMAL(10,2),
    notes VARCHAR(500),
    CONSTRAINT chk_prescription_quantity
      CHECK (quantity IS NULL OR quantity > 0),
    CONSTRAINT fk_prescription_item FOREIGN KEY (prescription_id)
      REFERENCES prescriptions(prescription_id)
      ON UPDATE RESTRICT ON DELETE CASCADE
) ENGINE=InnoDB;

-- 8. Billing and payments. Keep invoice and payment records separate.
CREATE TABLE invoices (
    invoice_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    patient_id BIGINT UNSIGNED NOT NULL,
    appointment_id BIGINT UNSIGNED,
    invoice_number VARCHAR(40) NOT NULL UNIQUE,
    invoice_date DATE NOT NULL,
    due_date DATE,
    subtotal DECIMAL(12,2) NOT NULL DEFAULT 0.00,
    discount DECIMAL(12,2) NOT NULL DEFAULT 0.00,
    tax DECIMAL(12,2) NOT NULL DEFAULT 0.00,
    total_amount DECIMAL(12,2) NOT NULL,
    status ENUM('UNPAID','PARTIALLY_PAID','PAID','VOID')
      NOT NULL DEFAULT 'UNPAID',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_invoice_amounts CHECK (
      subtotal >= 0 AND discount >= 0 AND tax >= 0 AND
      total_amount >= 0 AND discount <= subtotal
    ),
    CONSTRAINT fk_invoice_patient FOREIGN KEY (patient_id)
      REFERENCES patients(patient_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_invoice_appointment FOREIGN KEY (appointment_id)
      REFERENCES appointments(appointment_id)
      ON UPDATE RESTRICT ON DELETE SET NULL,
    INDEX idx_invoices_patient_date (patient_id, invoice_date),
    INDEX idx_invoices_status (status)
) ENGINE=InnoDB;

CREATE TABLE payments (
    payment_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    invoice_id BIGINT UNSIGNED NOT NULL,
    amount DECIMAL(12,2) NOT NULL,
    payment_date TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    payment_method ENUM('CASH','CARD','UPI','BANK_TRANSFER','OTHER')
      NOT NULL,
    transaction_reference VARCHAR(100) UNIQUE,
    status ENUM('PENDING','SUCCESS','FAILED','REFUNDED')
      NOT NULL DEFAULT 'PENDING',
    received_by_user_id BIGINT UNSIGNED,
    CONSTRAINT chk_payment_amount CHECK (amount > 0),
    CONSTRAINT fk_payment_invoice FOREIGN KEY (invoice_id)
      REFERENCES invoices(invoice_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_payment_receiver FOREIGN KEY (received_by_user_id)
      REFERENCES users(user_id)
      ON UPDATE RESTRICT ON DELETE SET NULL,
    INDEX idx_payments_invoice_date (invoice_id, payment_date)
) ENGINE=InnoDB;

-- 9. Basic audit trail for important actions. Do not store passwords or secrets here.
CREATE TABLE audit_logs (
    audit_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED,
    action VARCHAR(100) NOT NULL,
    entity_name VARCHAR(80) NOT NULL,
    entity_id BIGINT UNSIGNED,
    action_details TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_audit_user FOREIGN KEY (user_id)
      REFERENCES users(user_id)
      ON UPDATE RESTRICT ON DELETE SET NULL,
    INDEX idx_audit_user_date (user_id, created_at),
    INDEX idx_audit_entity (entity_name, entity_id)
) ENGINE=InnoDB;

-- Implementation notes:
-- * Enforce role/profile matching in backend transactions (e.g. a DOCTOR user
--   must have one doctors row; a PATIENT user must have one patients row).
-- * Validate patient appointment overlap and doctor schedule coverage in the
--   backend within a transaction; the unique key above blocks same-doctor,
--   same-start-time duplicates.
-- * Calculate invoice totals and payment balances in backend logic; do not
--   trust totals submitted by the browser.
-- * Use least-privilege database accounts, TLS, encrypted backups, and
--   application-level authorization for every read/write.
-- * Take regular backups and test restoration. Never expose medical records
--   across patient accounts.
