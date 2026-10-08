DROP TABLE IF EXISTS container_policies;
DROP TABLE IF EXISTS container_events;
DROP TABLE IF EXISTS container_samples;
DROP TABLE IF EXISTS containers;
DROP TABLE IF EXISTS docker_statuses;
ALTER TABLE servers DROP COLUMN IF EXISTS docker_enabled;
