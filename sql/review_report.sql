-- 复核报表 1：高风险主体（过去 24 小时）
SELECT
  token_hash,
  token_prefix,
  user_id,
  ip,
  req_count_24h,
  qps_avg_24h,
  req_peak_per_minute,
  err_count_24h,
  err_rate_pct,
  max_risk_score,
  risk_tags
FROM v_audit_suspects
WHERE max_risk_score >= 25
   OR req_peak_per_minute >= 120
   OR err_rate_pct >= 35
ORDER BY max_risk_score DESC, req_peak_per_minute DESC, req_count_24h DESC
LIMIT 100;

-- 复核报表 2：指定 token_hash 的最近 20 条样本（手动替换）
-- 将 __TOKEN_HASH__ 替换为目标 hash。
SELECT
  ts,
  route,
  method,
  status_code,
  latency_ms,
  model,
  ip,
  user_id,
  risk_score,
  risk_tags,
  LEFT(input_text, 1000) AS input_preview,
  LEFT(output_text, 1000) AS output_preview
FROM audit_logs
WHERE token_hash = '__TOKEN_HASH__'
ORDER BY ts DESC
LIMIT 20;
