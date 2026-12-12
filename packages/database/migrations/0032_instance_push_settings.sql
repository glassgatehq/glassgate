-- 0032: Instance-Wide Self-Hosted Push Relay Settings
-- Additive, forward-only migration enabling self-hosted Glassgate instances to configure
-- iOS push delivery (Off, Glassgate Push Relay / Custom Relay, or Direct APNs) in Web Settings.
--
-- Security invariant:
--   - glassgate_app can NEVER SELECT relay_private_key_pem or relay_bearer_token (write-only columns).
--   - glassgate_worker reads full config to sign Ed25519 PoP relay pushes and can UPDATE renewed cert columns only.
--   - glassgate_executor has no privileges on this table (least privilege).

CREATE TABLE IF NOT EXISTS instance_push_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  mode TEXT NOT NULL DEFAULT 'off' CHECK (mode IN ('off', 'relay', 'direct_apns')),
  relay_preset TEXT NOT NULL DEFAULT 'official' CHECK (relay_preset IN ('official', 'custom')),
  relay_url TEXT,
  relay_auth_mode TEXT NOT NULL DEFAULT 'ed25519_pop' CHECK (relay_auth_mode IN ('ed25519_pop', 'static_bearer')),
  relay_instance_id TEXT,
  relay_public_key_spki TEXT,
  relay_certificate TEXT,
  relay_cert_expires_at TIMESTAMPTZ,
  relay_cert_renew_after TIMESTAMPTZ,
  relay_private_key_pem TEXT,
  relay_bearer_token TEXT,
  has_relay_credentials BOOLEAN NOT NULL DEFAULT false,
  updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO instance_push_settings (id, mode, relay_preset)
VALUES (1, 'off', 'official')
ON CONFLICT (id) DO NOTHING;

REVOKE ALL ON instance_push_settings FROM PUBLIC, glassgate_app, glassgate_worker, glassgate_executor;

-- glassgate_app reads ONLY non-secret metadata columns (never private key or bearer token)
GRANT SELECT (
  id,
  mode,
  relay_preset,
  relay_url,
  relay_auth_mode,
  relay_instance_id,
  relay_public_key_spki,
  relay_certificate,
  relay_cert_expires_at,
  relay_cert_renew_after,
  has_relay_credentials,
  updated_by,
  updated_at
) ON instance_push_settings TO glassgate_app;

-- glassgate_app writes settings and fresh relay credentials (separate UPDATE statements avoid reading secret columns)
GRANT INSERT, UPDATE ON instance_push_settings TO glassgate_app;

-- glassgate_worker reads full configuration (including credentials) to dispatch pushes,
-- and may update ONLY renewed certificate metadata during automatic 30-day cert rotation.
GRANT SELECT ON instance_push_settings TO glassgate_worker;
GRANT UPDATE (
  relay_certificate,
  relay_cert_expires_at,
  relay_cert_renew_after,
  updated_at
) ON instance_push_settings TO glassgate_worker;
