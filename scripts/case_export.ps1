param(
  [Parameter(Mandatory = $true)]
  [string]$ConnString,

  [Parameter(Mandatory = $true)]
  [string]$TokenHash,

  [Parameter(Mandatory = $false)]
  [int]$Hours = 168,

  [Parameter(Mandatory = $false)]
  [string]$OutDir = ".\exports"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Get-Command psql -ErrorAction SilentlyContinue)) {
  throw "未找到 psql，请先安装 PostgreSQL 客户端并确保 psql 在 PATH 中。"
}

if ($TokenHash -notmatch "^[a-fA-F0-9]{64}$") {
  throw "TokenHash 格式错误，必须是 64 位十六进制字符串。"
}

if ($Hours -lt 1) {
  throw "Hours 必须大于等于 1。"
}

if (-not (Test-Path $OutDir)) {
  New-Item -ItemType Directory -Path $OutDir | Out-Null
}

$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$csvFile = Join-Path $OutDir "case-$($TokenHash.Substring(0, 12))-$timestamp.csv"
$summaryFile = Join-Path $OutDir "case-$($TokenHash.Substring(0, 12))-$timestamp-summary.txt"

$safeHours = [Math]::Min($Hours, 24 * 30)
$sqlCsv = @"
COPY (
  SELECT
    ts,
    route,
    method,
    status_code,
    latency_ms,
    user_id,
    token_prefix,
    token_hash,
    ip::text AS ip,
    model,
    risk_score,
    risk_tags,
    LEFT(input_text, 4000) AS input_text,
    LEFT(output_text, 4000) AS output_text
  FROM audit_logs
  WHERE token_hash = '$TokenHash'
    AND ts >= NOW() - INTERVAL '$safeHours hours'
  ORDER BY ts DESC
) TO STDOUT WITH CSV HEADER;
"@

$sqlSummary = @"
SELECT
  COUNT(*) AS total_requests,
  COUNT(*) FILTER (WHERE status_code >= 400) AS error_requests,
  MAX(risk_score) AS max_risk_score,
  MIN(ts) AS earliest_ts,
  MAX(ts) AS latest_ts
FROM audit_logs
WHERE token_hash = '$TokenHash'
  AND ts >= NOW() - INTERVAL '$safeHours hours';
"@

Write-Host "导出中: $csvFile"
psql "$ConnString" -v ON_ERROR_STOP=1 -c $sqlCsv | Out-File -FilePath $csvFile -Encoding utf8

Write-Host "生成摘要: $summaryFile"
psql "$ConnString" -v ON_ERROR_STOP=1 -c $sqlSummary | Out-File -FilePath $summaryFile -Encoding utf8

Write-Host "完成。"
Write-Host "CSV: $csvFile"
Write-Host "摘要: $summaryFile"
