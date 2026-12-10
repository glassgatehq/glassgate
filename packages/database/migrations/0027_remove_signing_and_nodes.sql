-- 0027: Remove private node & SSH Git commit signing tables and workspace flag

DROP TABLE IF EXISTS signing_requests;
DROP TABLE IF EXISTS signing_keys;
DROP TABLE IF EXISTS registered_checkouts;
DROP TABLE IF EXISTS node_heartbeats;
DROP TABLE IF EXISTS node_capabilities;
DROP TABLE IF EXISTS nodes;

ALTER TABLE workspaces
  DROP COLUMN IF EXISTS require_oob_git_signing;

UPDATE user_devices
SET purpose = 'approval'
WHERE purpose = 'node_transport';

UPDATE device_keys
SET purpose = 'approval'
WHERE purpose = 'node_transport';
