-- Non-destructive migration script for an existing HMS MySQL 8.0+ database.
-- Preserves all existing users, patients, doctors, appointments, records, and invoices.

USE hms;

-- 1. Ensure all 4 roles exist without duplicating rows.
INSERT IGNORE INTO roles (role_name)
VALUES ('ADMIN'), ('DOCTOR'), ('PATIENT'), ('RECEPTIONIST');

-- 2. Allow cancelled/no-show appointment slots to be rebooked.
-- Add active_slot_start generated column if missing and update unique index.
ALTER TABLE appointments
  ADD COLUMN IF NOT EXISTS active_slot_start TIME GENERATED ALWAYS AS (
    IF(status IN ('SCHEDULED','CONFIRMED'), start_time, NULL)
  ) STORED;

SET @old_idx := (
  SELECT COUNT(*) FROM information_schema.statistics
  WHERE table_schema = DATABASE()
    AND table_name = 'appointments'
    AND index_name = 'uq_doctor_appointment_slot'
    AND column_name = 'start_time'
);
SET @sql_drop := IF(@old_idx > 0, 'ALTER TABLE appointments DROP INDEX uq_doctor_appointment_slot', 'SELECT 1');
PREPARE stmt_drop FROM @sql_drop;
EXECUTE stmt_drop;
DEALLOCATE PREPARE stmt_drop;

SET @new_idx := (
  SELECT COUNT(*) FROM information_schema.statistics
  WHERE table_schema = DATABASE()
    AND table_name = 'appointments'
    AND index_name = 'uq_doctor_appointment_slot'
    AND column_name = 'active_slot_start'
);
SET @sql_add := IF(@new_idx = 0, 'ALTER TABLE appointments ADD CONSTRAINT uq_doctor_appointment_slot UNIQUE (doctor_id, appointment_date, active_slot_start)', 'SELECT 1');
PREPARE stmt_add FROM @sql_add;
EXECUTE stmt_add;
DEALLOCATE PREPARE stmt_add;

-- 3. Add revoked_tokens table for server-side JWT logout enforcement.
CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti VARCHAR(64) PRIMARY KEY,
    expires_at DATETIME NOT NULL,
    revoked_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_revoked_expires (expires_at)
) ENGINE=InnoDB;
