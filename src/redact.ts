import { createHash } from "node:crypto";

export interface RedactResult {
  text: string;
  tags: string[];
}

const PATTERNS: Array<{ regex: RegExp; tag: string; replacer: (m: string) => string }> = [
  {
    regex: /\bsk-[A-Za-z0-9]{16,}\b/g,
    tag: "secret_api_key",
    replacer: maskToken,
  },
  {
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]+\.[A-Za-z0-9._-]+\b/g,
    tag: "secret_jwt",
    replacer: maskToken,
  },
  {
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    tag: "pii_email",
    replacer: maskEmail,
  },
  {
    regex: /\b(?:\+?86[-\s]?)?1[3-9]\d{9}\b/g,
    tag: "pii_phone",
    replacer: maskToken,
  },
  {
    regex: /\b\d{17}[\dXx]\b/g,
    tag: "pii_cn_id_card",
    replacer: maskToken,
  },
  {
    regex: /\b(?:\d[ -]*?){12,19}\b/g,
    tag: "pii_bank_card",
    replacer: maskToken,
  },
];

const RISK_KEYWORDS: Array<{ keyword: RegExp; tag: string }> = [
  { keyword: /\bjailbreak\b/i, tag: "abuse_jailbreak" },
  { keyword: /\bprompt\s*injection\b/i, tag: "abuse_prompt_injection" },
  { keyword: /\bbypass\b/i, tag: "abuse_bypass" },
  { keyword: /\bddos\b/i, tag: "abuse_ddos" },
  { keyword: /\bspam\b/i, tag: "abuse_spam" },
  { keyword: /\bsqlmap\b/i, tag: "abuse_sqlmap" },
  { keyword: /绕过|越狱|注入|爆破|撞库/, tag: "abuse_cn_high_risk" },
];

export function redactText(input: string): RedactResult {
  if (!input) {
    return { text: "", tags: [] };
  }

  let text = input;
  const tags = new Set<string>();

  for (const pattern of PATTERNS) {
    if (pattern.regex.test(text)) {
      tags.add(pattern.tag);
      text = text.replace(pattern.regex, pattern.replacer);
    }
  }

  for (const rule of RISK_KEYWORDS) {
    if (rule.keyword.test(input)) {
      tags.add(rule.tag);
    }
  }

  return { text, tags: [...tags] };
}

export function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function tokenPrefix(token: string | null): string | null {
  if (!token) {
    return null;
  }
  if (token.length <= 8) {
    return token;
  }
  return `${token.slice(0, 8)}...`;
}

export function scoreRiskTags(tags: string[]): number {
  if (tags.length === 0) {
    return 0;
  }

  let score = 0;
  for (const tag of tags) {
    if (tag.startsWith("secret_")) {
      score += 20;
      continue;
    }
    if (tag.startsWith("pii_")) {
      score += 15;
      continue;
    }
    if (tag.startsWith("abuse_")) {
      score += 18;
      continue;
    }
    if (tag === "stream_partial") {
      score += 6;
      continue;
    }
    score += 10;
  }
  return Math.min(score, 100);
}

function maskToken(value: string): string {
  if (value.length <= 8) {
    return `${value[0] ?? "*"}***`;
  }
  const prefix = value.slice(0, 3);
  const suffix = value.slice(-3);
  return `${prefix}${"*".repeat(Math.max(3, value.length - 6))}${suffix}`;
}

function maskEmail(email: string): string {
  const atIndex = email.indexOf("@");
  if (atIndex <= 1) {
    return "***@***";
  }
  const user = email.slice(0, atIndex);
  const domain = email.slice(atIndex + 1);
  return `${user[0]}***${user.slice(-1)}@${domain}`;
}
