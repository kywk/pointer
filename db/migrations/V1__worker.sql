CREATE TABLE worker_heartbeat (
    worker_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    version text NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    last_run timestamptz NOT NULL DEFAULT now(),
    runs bigint NOT NULL DEFAULT 1,
    stopped_at timestamptz
);
