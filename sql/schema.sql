CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGSERIAL PRIMARY KEY,
  request_id UUID NOT NULL,
  ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  route TEXT NOT NULL,
  method TEXT NOT NULL,
  status_code INT,
  latency_ms INT,
  user_id TEXT,
  token_prefix TEXT,
  token_hash TEXT NOT NULL,
  ip INET,
  ua TEXT,
  model TEXT,
  input_text TEXT,
  output_text TEXT,
  prompt_tokens INT,
  completion_tokens INT,
  total_tokens INT,
  risk_score INT NOT NULL DEFAULT 0,
  risk_tags TEXT[] NOT NULL DEFAULT '{}',
  stream_partial BOOLEAN NOT NULL DEFAULT FALSE,
  upstream_error TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs (ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_token_hash ON audit_logs (token_hash);
CREATE INDEX IF NOT EXISTS idx_audit_user_id ON audit_logs (user_id);
CREATE INDEX IF NOT EXISTS idx_audit_ip ON audit_logs (ip);
CREATE INDEX IF NOT EXISTS idx_audit_risk ON audit_logs (risk_score DESC, ts DESC);
