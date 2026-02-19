# new-api 审计代理（Zeabur）

这个项目用于给 `new-api` 增加可复核的输入/输出审计日志能力，便于识别滥用并做人工封禁。

## 能力概览

- 代理转发：`Client -> audit-proxy -> new-api`
- 审计字段：用户标识、token hash、IP、模型、输入、输出、状态码、耗时、token 用量
- 强脱敏：API Key / JWT / 邮箱 / 手机号 / 身份证 / 银行卡
- 风险标签：敏感信息泄漏、常见滥用关键词、流式响应不完整标记
- 复核脚本：按 `token_hash` 导出证据 CSV
- 数据保留：7 天自动清理（配合定时任务执行 `sql/retention.sql`）

## 目录

```text
src/
  index.ts           # 代理主逻辑 + 审计写库
  redact.ts          # 脱敏与风险评分
sql/
  schema.sql         # 建表与索引
  views.sql          # 可疑主体聚合视图
  review_report.sql  # 人工复核查询
  retention.sql      # 7天清理
scripts/
  case_export.ps1    # 导出证据包
```

## 环境变量

参考 `.env.example`：

- `UPSTREAM_BASE_URL`：new-api 内网地址，例如 `http://new-api:3000`
- `AUDIT_PG_DSN`：审计库 PostgreSQL 连接串
- `AUDIT_PG_SSLMODE`：`require` 或 `disable`
- `AUDIT_BODY_MAX_KB`：单次最多记录多少 KB（默认 256）
- `AUDIT_SAMPLE_RATE`：采样率（0~1，默认 1）
- `AUDIT_TIMEOUT_MS`：审计写库超时（默认 150ms）
- `UPSTREAM_TIMEOUT_MS`：请求上游超时（默认 120000ms）
- `AUDIT_PG_POOL_MAX`：连接池大小（默认 8）
- `PORT`：服务端口（默认 3000）

## 本地运行

```bash
npm install
npm run check
npm run dev
```

## Docker 构建

```bash
docker build -t new-api-audit-proxy:latest .
docker run --rm -p 3000:3000 --env-file .env new-api-audit-proxy:latest
```

## 数据库初始化

先执行：

```sql
\i sql/schema.sql
\i sql/views.sql
```

日常复核：

```sql
\i sql/review_report.sql
```

每日清理（建议 crontab / Zeabur 定时任务）：

```sql
\i sql/retention.sql
```

## 证据导出（人工复核）

```powershell
pwsh ./scripts/case_export.ps1 `
  -ConnString "postgresql://audit_user:audit_pass@host:5432/audit_db" `
  -TokenHash "填写64位token_hash" `
  -Hours 168 `
  -OutDir ".\exports"
```

## Zeabur 部署建议

1. 新建一个 `audit-proxy` 服务，镜像使用本仓库 Dockerfile。
2. 配置上述环境变量，确保 `UPSTREAM_BASE_URL` 指向现有 `new-api` 服务内网地址。
3. 域名切到 `audit-proxy`，由代理转发到 `new-api`。
4. 新建 Postgres 审计库并执行 SQL 初始化。
5. 配置每日执行 `retention.sql`。
