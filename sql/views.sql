CREATE OR REPLACE VIEW v_audit_suspects AS
WITH base AS (
  SELECT *
  FROM audit_logs
  WHERE ts >= NOW() - INTERVAL '24 hours'
),
minute_buckets AS (
  SELECT
    token_hash,
    date_trunc('minute', ts) AS minute_ts,
    COUNT(*) AS req_per_minute
  FROM base
  GROUP BY token_hash, date_trunc('minute', ts)
),
risk_tags AS (
  SELECT
    b.token_hash,
    STRING_AGG(DISTINCT t.tag, ',') AS risk_tag_list
  FROM base b
  LEFT JOIN LATERAL unnest(b.risk_tags) AS t(tag) ON TRUE
  GROUP BY b.token_hash
)
SELECT
  b.token_hash,
  MAX(b.token_prefix) AS token_prefix,
  MAX(b.user_id) AS user_id,
  MAX(b.ip) AS ip,
  COUNT(*) AS req_count_24h,
  ROUND(COUNT(*)::numeric / 86400, 4) AS qps_avg_24h,
  COALESCE(MAX(m.req_per_minute), 0) AS req_peak_per_minute,
  COUNT(*) FILTER (WHERE b.status_code >= 400) AS err_count_24h,
  ROUND(
    100 * COUNT(*) FILTER (WHERE b.status_code >= 400)::numeric
    / GREATEST(COUNT(*), 1),
    2
  ) AS err_rate_pct,
  MAX(b.risk_score) AS max_risk_score,
  COALESCE(r.risk_tag_list, '') AS risk_tags
FROM base b
LEFT JOIN minute_buckets m ON b.token_hash = m.token_hash
LEFT JOIN risk_tags r ON b.token_hash = r.token_hash
GROUP BY b.token_hash, r.risk_tag_list
ORDER BY max_risk_score DESC, req_count_24h DESC;
