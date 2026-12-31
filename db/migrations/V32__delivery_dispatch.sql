-- A completed request write is independent of the provider's reply.
-- Earlier attempts have no such evidence. Never infer it from started_at.
ALTER TABLE delivery_attempt ADD COLUMN dispatched_at timestamptz;
