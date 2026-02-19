DELETE FROM audit_logs
WHERE ts < NOW() - INTERVAL '7 days';

-- 可选：清理后刷新统计信息
ANALYZE audit_logs;
