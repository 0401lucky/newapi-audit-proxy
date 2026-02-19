import Fastify, { type FastifyReply, type FastifyRequest } from "fastify";
import rawBodyPlugin from "fastify-raw-body";
import { once } from "node:events";
import { randomUUID } from "node:crypto";
import { Pool } from "pg";
import { hashToken, redactText, scoreRiskTags, tokenPrefix } from "./redact.js";

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

const AUDITABLE_PATHS = ["/v1/chat/completions", "/v1/responses", "/v1/embeddings"];

interface EnvConfig {
  upstreamBaseUrl: string;
  auditPgDsn: string;
  auditBodyMaxBytes: number;
  auditSampleRate: number;
  auditTimeoutMs: number;
  auditPort: number;
  upstreamTimeoutMs: number;
  pgPoolMax: number;
  usePgSsl: boolean;
}

interface AuditRecord {
  requestId: string;
  route: string;
  method: string;
  statusCode: number;
  latencyMs: number;
  userId: string | null;
  tokenPrefix: string | null;
  tokenHash: string;
  ip: string | null;
  ua: string | null;
  model: string | null;
  inputText: string;
  outputText: string;
  promptTokens: number | null;
  completionTokens: number | null;
  totalTokens: number | null;
  riskScore: number;
  riskTags: string[];
  streamPartial: boolean;
  upstreamError: string | null;
}

interface UsageFields {
  promptTokens: number | null;
  completionTokens: number | null;
  totalTokens: number | null;
}

interface OutputExtractResult extends UsageFields {
  outputText: string;
}

const env = loadEnv();

const app = Fastify({
  logger: true,
  trustProxy: true,
  bodyLimit: env.auditBodyMaxBytes,
});

await app.register(rawBodyPlugin, {
  field: "rawBody",
  global: false,
  encoding: false,
  runFirst: true,
});

const pool = new Pool({
  connectionString: env.auditPgDsn,
  max: env.pgPoolMax,
  ssl: env.usePgSsl ? { rejectUnauthorized: false } : undefined,
});

app.get("/healthz", async () => ({
  ok: true,
  time: new Date().toISOString(),
}));

app.all(
  "/*",
  {
    config: { rawBody: true },
  },
  async (request, reply) => {
    const startedAt = Date.now();
    const routePath = normalizePath(request.url);
    const requestId = getHeader(request.headers, "x-request-id") ?? randomUUID();
    const shouldAudit = shouldAuditRoute(routePath) && Math.random() <= env.auditSampleRate;
    const requestBuffer = toBuffer(request.rawBody);
    const requestBodyText = limitBuffer(requestBuffer, env.auditBodyMaxBytes).toString("utf8");
    const requestJson = parseJson(requestBodyText);
    const model = extractModel(requestJson);
    const clientIp = extractClientIp(request);
    const userId =
      getHeader(request.headers, "x-user-id") ??
      getHeader(request.headers, "x-consumer-id") ??
      getHeader(request.headers, "x-api-user") ??
      null;
    const bearerToken = parseBearerToken(getHeader(request.headers, "authorization"));
    const tokenHash = hashToken(bearerToken ?? "anonymous");
    const tPrefix = tokenPrefix(bearerToken);
    const userAgent = getHeader(request.headers, "user-agent");
    const upstreamUrl = joinUpstreamUrl(env.upstreamBaseUrl, request.url);
    const isDeclaredStream = isStreamRequest(requestJson);
    const forwardHeaders = buildForwardHeaders(request.headers, requestId);

    let statusCode = 502;
    let responseContentType = "";
    let outputTextRaw = "";
    let promptTokens: number | null = null;
    let completionTokens: number | null = null;
    let totalTokens: number | null = null;
    let upstreamError: string | null = null;
    let streamPartial = false;

    try {
      const upstreamResponse = await fetchWithTimeout(
        upstreamUrl,
        {
          method: request.method,
          headers: forwardHeaders,
          body: shouldAttachBody(request.method, requestBuffer)
            ? new Uint8Array(requestBuffer)
            : undefined,
        },
        env.upstreamTimeoutMs,
      );

      statusCode = upstreamResponse.status;
      responseContentType = upstreamResponse.headers.get("content-type") ?? "";
      const isEventStream = responseContentType.includes("text/event-stream") || isDeclaredStream;

      if (isEventStream && upstreamResponse.body) {
        const streamResult = await relayStreamWithCapture(
          upstreamResponse,
          reply,
          env.auditBodyMaxBytes,
        );
        outputTextRaw = streamResult.capturedText;
        streamPartial = streamResult.truncated;
      } else {
        const responseBuffer = Buffer.from(await upstreamResponse.arrayBuffer());
        const outputExtract = extractOutputText(
          routePath,
          responseContentType,
          limitBuffer(responseBuffer, env.auditBodyMaxBytes).toString("utf8"),
        );
        outputTextRaw = outputExtract.outputText;
        promptTokens = outputExtract.promptTokens;
        completionTokens = outputExtract.completionTokens;
        totalTokens = outputExtract.totalTokens;

        applyReplyHeaders(reply, upstreamResponse.headers);
        reply.code(statusCode).send(responseBuffer);
      }
    } catch (error) {
      upstreamError = limitString(String(error), 400);
      outputTextRaw = JSON.stringify({
        error: {
          type: "proxy_error",
          message: "upstream request failed",
        },
      });
      if (!reply.sent) {
        reply.code(502).send({
          error: {
            type: "proxy_error",
            message: "upstream request failed",
          },
        });
      }
    } finally {
      const latencyMs = Date.now() - startedAt;
      if (shouldAudit) {
        const inputText = extractInputText(routePath, requestJson, requestBodyText);
        const redactedInput = redactText(limitString(inputText, env.auditBodyMaxBytes));
        const redactedOutput = redactText(limitString(outputTextRaw, env.auditBodyMaxBytes));
        const riskTags = new Set<string>([...redactedInput.tags, ...redactedOutput.tags]);
        if (streamPartial) {
          riskTags.add("stream_partial");
        }
        if (statusCode >= 500 || upstreamError) {
          riskTags.add("upstream_error");
        }

        const record: AuditRecord = {
          requestId,
          route: routePath,
          method: request.method,
          statusCode,
          latencyMs,
          userId,
          tokenPrefix: tPrefix,
          tokenHash,
          ip: clientIp,
          ua: userAgent,
          model,
          inputText: redactedInput.text,
          outputText: redactedOutput.text,
          promptTokens,
          completionTokens,
          totalTokens,
          riskScore: scoreRiskTags([...riskTags]),
          riskTags: [...riskTags],
          streamPartial,
          upstreamError,
        };
        fireAndForgetAuditInsert(record, pool, env.auditTimeoutMs);
      }
    }
  },
);

app.addHook("onClose", async () => {
  await pool.end();
});

try {
  await app.listen({ host: "0.0.0.0", port: env.auditPort });
  app.log.info({ port: env.auditPort }, "audit proxy started");
} catch (error) {
  app.log.error(error, "failed to start audit proxy");
  process.exit(1);
}

function loadEnv(): EnvConfig {
  const upstreamBaseUrl = mustGetEnv("UPSTREAM_BASE_URL");
  const auditPgDsn = mustGetEnv("AUDIT_PG_DSN");
  const auditBodyMaxKb = numberEnv("AUDIT_BODY_MAX_KB", 256);
  const auditSampleRate = numberEnv("AUDIT_SAMPLE_RATE", 1);
  const auditTimeoutMs = numberEnv("AUDIT_TIMEOUT_MS", 150);
  const auditPort = numberEnv("PORT", 3000);
  const upstreamTimeoutMs = numberEnv("UPSTREAM_TIMEOUT_MS", 120000);
  const pgPoolMax = numberEnv("AUDIT_PG_POOL_MAX", 8);
  const usePgSsl = (process.env.AUDIT_PG_SSLMODE ?? "disable").toLowerCase() === "require";

  return {
    upstreamBaseUrl,
    auditPgDsn,
    auditBodyMaxBytes: Math.max(8 * 1024, auditBodyMaxKb * 1024),
    auditSampleRate: Math.min(Math.max(auditSampleRate, 0), 1),
    auditTimeoutMs: Math.max(50, auditTimeoutMs),
    auditPort,
    upstreamTimeoutMs: Math.max(1000, upstreamTimeoutMs),
    pgPoolMax: Math.max(1, pgPoolMax),
    usePgSsl,
  };
}

function numberEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) {
    return fallback;
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed)) {
    throw new Error(`环境变量 ${name} 不是数字`);
  }
  return parsed;
}

function mustGetEnv(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`缺少必填环境变量: ${name}`);
  }
  return value;
}

function shouldAuditRoute(routePath: string): boolean {
  return AUDITABLE_PATHS.some((prefix) => routePath.startsWith(prefix));
}

function normalizePath(rawUrl: string): string {
  const parsed = new URL(rawUrl, "http://audit-proxy.local");
  return parsed.pathname;
}

function joinUpstreamUrl(base: string, rawUrl: string): string {
  const url = new URL(rawUrl, base);
  return url.toString();
}

function parseJson(raw: string): unknown {
  if (!raw) {
    return null;
  }
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function getHeader(headers: FastifyRequest["headers"], key: string): string | null {
  const value = headers[key];
  if (Array.isArray(value)) {
    return value.join(",");
  }
  if (typeof value === "string") {
    return value;
  }
  return null;
}

function parseBearerToken(authorization: string | null): string | null {
  if (!authorization) {
    return null;
  }
  const parts = authorization.trim().split(/\s+/);
  if (parts.length === 2 && /^bearer$/i.test(parts[0])) {
    return parts[1];
  }
  return null;
}

function buildForwardHeaders(headers: FastifyRequest["headers"], requestId: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [key, rawValue] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (lower === "host" || lower === "content-length" || HOP_BY_HOP_HEADERS.has(lower)) {
      continue;
    }
    if (typeof rawValue === "string") {
      result[key] = rawValue;
      continue;
    }
    if (Array.isArray(rawValue)) {
      result[key] = rawValue.join(",");
    }
  }
  result["x-request-id"] = requestId;
  return result;
}

function shouldAttachBody(method: string, buffer: Buffer): boolean {
  const upper = method.toUpperCase();
  if (upper === "GET" || upper === "HEAD") {
    return false;
  }
  return buffer.length > 0;
}

function applyReplyHeaders(reply: FastifyReply, headers: Headers): void {
  const setCookies = getSetCookie(headers);
  headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower) || lower === "set-cookie") {
      return;
    }
    reply.header(key, value);
  });
  if (setCookies.length > 0) {
    reply.header("set-cookie", setCookies);
  }
}

function applyRawHeaders(reply: FastifyReply, headers: Headers): void {
  const setCookies = getSetCookie(headers);
  headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower) || lower === "set-cookie") {
      return;
    }
    reply.raw.setHeader(key, value);
  });
  if (setCookies.length > 0) {
    reply.raw.setHeader("set-cookie", setCookies);
  }
}

function getSetCookie(headers: Headers): string[] {
  const target = headers as Headers & { getSetCookie?: () => string[] };
  if (typeof target.getSetCookie === "function") {
    return target.getSetCookie();
  }
  const fallback = headers.get("set-cookie");
  return fallback ? [fallback] : [];
}

async function relayStreamWithCapture(
  upstreamResponse: Response,
  reply: FastifyReply,
  maxCaptureBytes: number,
): Promise<{ capturedText: string; truncated: boolean }> {
  let capturedLength = 0;
  let truncated = false;
  const chunks: Buffer[] = [];

  reply.hijack();
  reply.raw.statusCode = upstreamResponse.status;
  applyRawHeaders(reply, upstreamResponse.headers);

  const reader = upstreamResponse.body?.getReader();
  if (!reader) {
    reply.raw.end();
    return { capturedText: "", truncated: false };
  }

  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    if (!value) {
      continue;
    }
    const chunk = Buffer.from(value);
    const remain = maxCaptureBytes - capturedLength;
    if (remain > 0) {
      if (chunk.length > remain) {
        chunks.push(chunk.subarray(0, remain));
        capturedLength += remain;
        truncated = true;
      } else {
        chunks.push(chunk);
        capturedLength += chunk.length;
      }
    } else {
      truncated = true;
    }

    if (!reply.raw.write(chunk)) {
      await once(reply.raw, "drain");
    }
  }

  reply.raw.end();
  return {
    capturedText: Buffer.concat(chunks).toString("utf8"),
    truncated,
  };
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal, redirect: "manual" });
  } finally {
    clearTimeout(timer);
  }
}

function extractInputText(routePath: string, requestJson: unknown, fallbackRaw: string): string {
  if (!requestJson || typeof requestJson !== "object") {
    return fallbackRaw;
  }

  const obj = requestJson as Record<string, unknown>;
  if (routePath.startsWith("/v1/chat/completions")) {
    const messages = Array.isArray(obj.messages) ? obj.messages : [];
    const lines = messages
      .map((msg) => {
        if (!msg || typeof msg !== "object") {
          return "";
        }
        const item = msg as Record<string, unknown>;
        const role = typeof item.role === "string" ? item.role : "unknown";
        const content = flattenToText(item.content);
        return `${role}: ${content}`;
      })
      .filter(Boolean);
    return lines.join("\n");
  }

  if (routePath.startsWith("/v1/responses")) {
    const value = obj.input ?? obj.instructions ?? obj.messages ?? obj.prompt ?? obj;
    return flattenToText(value);
  }

  if (routePath.startsWith("/v1/embeddings")) {
    return flattenToText(obj.input ?? obj);
  }

  return fallbackRaw;
}

function extractOutputText(routePath: string, contentType: string, rawOutput: string): OutputExtractResult {
  const baseResult: OutputExtractResult = {
    outputText: rawOutput,
    promptTokens: null,
    completionTokens: null,
    totalTokens: null,
  };

  if (!contentType.toLowerCase().includes("application/json")) {
    return baseResult;
  }

  const parsed = parseJson(rawOutput);
  if (!parsed || typeof parsed !== "object") {
    return baseResult;
  }

  const obj = parsed as Record<string, unknown>;
  const usage = extractUsage(obj);

  if (routePath.startsWith("/v1/chat/completions")) {
    const choices = Array.isArray(obj.choices) ? obj.choices : [];
    const text = choices
      .map((choice) => {
        if (!choice || typeof choice !== "object") {
          return "";
        }
        const item = choice as Record<string, unknown>;
        return flattenToText(item.message ?? item.delta ?? item.text);
      })
      .filter(Boolean)
      .join("\n");
    return { ...usage, outputText: text || rawOutput };
  }

  if (routePath.startsWith("/v1/responses")) {
    const text =
      flattenToText(obj.output_text) ||
      flattenToText(obj.output) ||
      flattenToText(obj.response) ||
      rawOutput;
    return { ...usage, outputText: text };
  }

  return { ...usage, outputText: rawOutput };
}

function extractUsage(obj: Record<string, unknown>): UsageFields {
  const usage = obj.usage;
  if (!usage || typeof usage !== "object") {
    return {
      promptTokens: null,
      completionTokens: null,
      totalTokens: null,
    };
  }
  const item = usage as Record<string, unknown>;
  return {
    promptTokens: toNullableNumber(item.prompt_tokens),
    completionTokens: toNullableNumber(item.completion_tokens),
    totalTokens: toNullableNumber(item.total_tokens),
  };
}

function toNullableNumber(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  return null;
}

function extractModel(requestJson: unknown): string | null {
  if (!requestJson || typeof requestJson !== "object") {
    return null;
  }
  const model = (requestJson as Record<string, unknown>).model;
  return typeof model === "string" ? model : null;
}

function isStreamRequest(requestJson: unknown): boolean {
  if (!requestJson || typeof requestJson !== "object") {
    return false;
  }
  return (requestJson as Record<string, unknown>).stream === true;
}

function flattenToText(value: unknown): string {
  if (value === null || value === undefined) {
    return "";
  }
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => flattenToText(item)).filter(Boolean).join("\n");
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    if (typeof obj.text === "string") {
      return obj.text;
    }
    if (typeof obj.content === "string") {
      return obj.content;
    }
    return Object.values(obj).map((item) => flattenToText(item)).filter(Boolean).join(" ");
  }
  return "";
}

function extractClientIp(request: FastifyRequest): string | null {
  const xff = getHeader(request.headers, "x-forwarded-for");
  if (xff) {
    return xff.split(",")[0]?.trim() ?? null;
  }
  return request.ip ?? null;
}

function toBuffer(raw: string | Buffer | undefined): Buffer {
  if (!raw) {
    return Buffer.alloc(0);
  }
  if (Buffer.isBuffer(raw)) {
    return raw;
  }
  return Buffer.from(raw, "utf8");
}

function limitBuffer(buffer: Buffer, maxBytes: number): Buffer {
  if (buffer.length <= maxBytes) {
    return buffer;
  }
  return buffer.subarray(0, maxBytes);
}

function limitString(value: string, maxBytes: number): string {
  const raw = Buffer.from(value, "utf8");
  if (raw.length <= maxBytes) {
    return value;
  }
  return raw.subarray(0, maxBytes).toString("utf8");
}

function fireAndForgetAuditInsert(record: AuditRecord, dbPool: Pool, timeoutMs: number): void {
  void Promise.race([
    insertAuditRecord(record, dbPool),
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error("审计写入超时")), timeoutMs),
    ),
  ]).catch((error) => {
    app.log.error({ error: String(error), requestId: record.requestId }, "audit insert failed");
  });
}

async function insertAuditRecord(record: AuditRecord, dbPool: Pool): Promise<void> {
  await dbPool.query(
    `
    INSERT INTO audit_logs (
      request_id, route, method, status_code, latency_ms, user_id,
      token_prefix, token_hash, ip, ua, model, input_text, output_text,
      prompt_tokens, completion_tokens, total_tokens, risk_score,
      risk_tags, stream_partial, upstream_error
    ) VALUES (
      $1, $2, $3, $4, $5, $6,
      $7, $8, $9::inet, $10, $11, $12, $13,
      $14, $15, $16, $17,
      $18::text[], $19, $20
    )
    `,
    [
      record.requestId,
      record.route,
      record.method,
      record.statusCode,
      record.latencyMs,
      record.userId,
      record.tokenPrefix,
      record.tokenHash,
      record.ip,
      record.ua,
      record.model,
      record.inputText,
      record.outputText,
      record.promptTokens,
      record.completionTokens,
      record.totalTokens,
      record.riskScore,
      record.riskTags,
      record.streamPartial,
      record.upstreamError,
    ],
  );
}
