-- 0022: Enforce case-insensitive unique non-empty email addresses on users
-- Non-destructive & idempotent.

UPDATE users
SET email = lower(trim(email))
WHERE email <> lower(trim(email))
  AND NOT EXISTS (
    SELECT 1
    FROM users u2
    WHERE u2.id <> users.id
      AND lower(trim(u2.email)) = lower(trim(users.email))
  );

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower
  ON users (lower(trim(email)));
