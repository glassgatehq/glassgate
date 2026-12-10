-- Glassgate Instance-Wide Signup Policy (v0.1)

CREATE TABLE IF NOT EXISTS instance_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  allow_public_signup BOOLEAN NOT NULL DEFAULT true,
  allowed_signup_emails JSONB NOT NULL DEFAULT '[]'::jsonb,
  updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO instance_settings (id, allow_public_signup, allowed_signup_emails)
VALUES (1, true, '[]'::jsonb)
ON CONFLICT (id) DO NOTHING;

GRANT SELECT, INSERT, UPDATE ON instance_settings TO glassgate_app;
GRANT SELECT ON instance_settings TO glassgate_worker, glassgate_executor;
