-- Remove employee self-registration and its pending-approval lifecycle.
-- No employee rows are deleted or rewritten. Abort if a pending record exists
-- so an operator can handle it explicitly before applying this migration.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM app.employees WHERE status = 'pending') THEN
        RAISE EXCEPTION 'Pending employee rows exist; handle them before migration 002.';
    END IF;
END $$;

ALTER TABLE app.employees ALTER COLUMN status SET DEFAULT 'active';
ALTER TABLE app.employees DROP CONSTRAINT IF EXISTS employees_status_check;
ALTER TABLE app.employees ADD CONSTRAINT employees_status_check
    CHECK (status IN ('active', 'disabled'));

REVOKE INSERT ON app.employees FROM app_login;
REVOKE INSERT (username, name, department, email, phone, password)
    ON app.employees FROM app_login;
REVOKE USAGE, SELECT ON SEQUENCE app.employees_id_seq FROM app_login;
