-- Whether a container's failing health check raises an alert. NULL follows
-- the global setting docker.alerts.unhealthy (config.yml or the UI).
ALTER TABLE container_policies ADD COLUMN unhealthy_alerts boolean;
