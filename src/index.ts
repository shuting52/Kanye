/**
 * ============================================================================
 *  Muse 卡密验证服务 · 防爆破 / Ed25519 签名加固版（Cloudflare Worker）
 * ============================================================================
 *
 *  100% 兼容现有客户端接口：
 *    POST /activate   { key, machine }  -> { ok, tier, tier_label, duration_seconds,
 *                                           permanent, remaining_seconds, expires,
 *                                           created, activated, unbind_count,
 *                                           token, token_exp }  | { ok:false, error }
 *    POST /check      { key, machine }  -> 同上（成功时同样签发短期 Ed25519 令牌）
 *    POST /unbind     { key, machine }  -> 同上（不含 token；本人解绑每次扣 1 小时、每月最多 10 次）
 *    POST /admin/*    （X-Admin-Password 请求头 或 body.admin_password 字段）
 *      /admin/create  { tier, count, note? }        -> { ok, keys: [...] }
 *      /admin/list    {}                            -> { ok, rows: [...] }
 *      /admin/extend  { key?|id?, tier }            -> { ok, row }
 *      /admin/reduce  { key?|id?, tier, confirm_permanent? } -> { ok, row }
 *      /admin/ban     { key?|id? }                  -> { ok, banned }
 *      /admin/disable { key?|id? }                  -> { ok, disabled }
 *      /admin/reset_machine { key?|id? }            -> { ok }
 *      /admin/delete  { key?|id? }                  -> { ok }
 *      /admin/audit   { limit? }                    -> { ok, entries: [...] }
 *      /admin/import  { cards: [...] }              -> { ok, imported, skipped, errors }  （旧服务器卡密迁移）
 *
 *  新增接口：
 *    POST /v1/config  { token, machine }（或 Authorization: Bearer <token>）
 *      -> 校验 Ed25519 令牌签名 + 未过期 + 设备匹配 + 卡密仍在有效期/未被封禁/未被改绑
 *      -> { ok:true, tier, tier_label, permanent, expires, token_exp, config:{...} }
 *    GET  /healthz    -> { ok:true }
 *
 *  安全机制：
 *    1. 卡密高熵随机生成（crypto.getRandomValues，24 位无歧义字符，30 字符字母表拒绝采样，无连续序列）。
 *    2. KV 只存 HMAC-SHA256(KEY_HMAC_PEPPER, normalizedKey)，绝不存明文卡密；比对用恒定时间比较。
 *    3. IP + 设备码哈希 + 卡密哈希 三维限流：10 分钟 5 次失败锁 15 分钟；1 小时 15 次失败锁 24 小时（429 + Retry-After）。
 *    4. 后台密码：恒定时间比较；15 分钟 3 次失败锁该 IP 1 小时；每次失败/锁定写审计日志（脱敏）。
 *    5. 成功 /activate 与 /check 签发短期 Ed25519 令牌 { kh, mh, tier, perm, exp, iat, jti }，TTL 默认 6h（最长 24h，且不超过卡密到期时间）。
 *    6. 单机绑定：一卡一机；换机必须解绑（或后台强制解绑）；同机重复激活不重复计时；解绑不重置到期时间。
 *    7. 安全响应头：Cache-Control: no-store、X-Content-Type-Options: nosniff、CSP、HSTS；默认关闭 CORS；请求体 ≤ 4 KB。
 *    8. 可选 ADMIN_IP_ALLOWLIST（IP / IPv4 CIDR）与自定义 ADMIN_PATH_PREFIX（隐藏 /admin 路径）。
 * ============================================================================
 */

/* -------------------------------------------------------------------------- */
/*  Minimal Cloudflare KV / Env types (no external dependencies needed)       */
/* -------------------------------------------------------------------------- */

export interface KVNamespaceLike {
  get(key: string): Promise<string | null>;
  put(
    key: string,
    value: string,
    options?: { expirationTtl?: number; expiration?: number },
  ): Promise<void>;
  delete(key: string): Promise<void>;
  list(options?: {
    prefix?: string;
    cursor?: string;
    limit?: number;
  }): Promise<{
    keys: Array<{ name: string }>;
    list_complete: boolean;
    cursor?: string;
  }>;
}

export interface Env {
  /** 卡密记录（card:*）、审计日志（audit:*） */
  LICENSE_KV: KVNamespaceLike;
  /** 限流记录（rl:*） */
  RATE_LIMIT_KV: KVNamespaceLike;

  /** 后台密码（Cloudflare Secret） */
  ADMIN_PASSWORD?: string;
  /** Ed25519 私钥 PKCS#8 Base64（Cloudflare Secret） */
  ED25519_PRIVATE_KEY_PKCS8_B64?: string;
  /** 卡密 HMAC 哈希胡椒（Cloudflare Secret，≥16 字符；发卡后不要更改！） */
  KEY_HMAC_PEPPER?: string;

  /** 可选：后台 IP 白名单，逗号分隔，支持 1.2.3.4 与 10.0.0.0/8 及 IPv6 精确匹配 */
  ADMIN_IP_ALLOWLIST?: string;
  /** 可选：自定义后台路径前缀（例如 /x9f2-admin），设置后默认 /admin/* 全部 404 */
  ADMIN_PATH_PREFIX?: string;
  /** 可选：CORS 允许来源（逗号分隔）；默认不输出任何 CORS 头 */
  CORS_ORIGINS?: string;
  /** 可选：令牌 TTL 秒数，默认 21600（6h），夹紧到 60–86400 */
  TOKEN_TTL_SECONDS?: string;
  /** 可选：/v1/config 返回的 JSON 字符串（服务器下发的提示词/预设/VIP 配置） */
  SERVER_CONFIG_JSON?: string;
  /** 可选：每月自助解绑次数上限，默认 10 */
  MAX_UNBIND_PER_MONTH?: string;
  /** 可选：自助解绑每次扣除的秒数，默认 3600（1 小时） */
  UNBIND_COST_SECONDS?: string;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
}

/* -------------------------------------------------------------------------- */
/*  Constants                                                                 */
/* -------------------------------------------------------------------------- */

export const TIERS: Record<
  string,
  { label: string; seconds: number; permanent?: boolean }
> = {
  trial15: { label: "青铜·15分钟试用", seconds: 15 * 60 },
  experience1h: { label: "白银·1小时体验", seconds: 60 * 60 },
  hour: { label: "白银·1小时体验", seconds: 60 * 60 },
  day: { label: "黄金·1天", seconds: 24 * 60 * 60 },
  month: { label: "铂金·1个月", seconds: 30 * 24 * 60 * 60 },
  quarter: { label: "钻石·1季度", seconds: 90 * 24 * 60 * 60 },
  year: { label: "星耀·1年", seconds: 365 * 24 * 60 * 60 },
  forever: { label: "王者·永久", seconds: 0, permanent: true },
  custom: { label: "自定义", seconds: 0 },
};

/** 30 字符无歧义字母表（去掉 0 O 1 I L U） */
export const KEY_ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ";
export const KEY_GROUPS = 6;
export const KEY_GROUP_LEN = 4;
export const KEY_LENGTH = KEY_GROUPS * KEY_GROUP_LEN; // 24 chars >= 20

export const BODY_LIMIT_BYTES = 4096; // ≤ 4 KB（所有敏感接口）
export const IMPORT_BODY_LIMIT_BYTES = 64 * 1024; // /admin/import 单独放宽到 64 KB
export const MAX_CREATE_COUNT = 500;
export const MAX_IMPORT_CARDS = 200;
export const DEFAULT_TOKEN_TTL_SECONDS = 6 * 60 * 60; // 6h
export const MAX_TOKEN_TTL_SECONDS = 24 * 60 * 60; // 24h
export const DEFAULT_MAX_UNBIND_PER_MONTH = 10;
export const DEFAULT_UNBIND_COST_SECONDS = 60 * 60; // 1h
export const DEFAULT_ADMIN_PATH = "/admin";

/** 用户接口（/activate、/check、/unbind、/v1/config）限流策略 */
export const USER_RATE_POLICY = {
  shortWindowMs: 10 * 60 * 1000, // 10 分钟
  shortLimit: 5, // 5 次失败
  shortLockMs: 15 * 60 * 1000, // 锁 15 分钟
  longWindowMs: 60 * 60 * 1000, // 1 小时
  longLimit: 15, // 15 次失败
  longLockMs: 24 * 60 * 60 * 1000, // 锁 24 小时
};

/** 后台接口（/admin/*）限流策略：15 分钟 3 次失败 → 锁 1 小时 */
export const ADMIN_RATE_POLICY = {
  shortWindowMs: 15 * 60 * 1000,
  shortLimit: 3,
  shortLockMs: 60 * 60 * 1000,
  longWindowMs: 15 * 60 * 1000,
  longLimit: Number.POSITIVE_INFINITY,
  longLockMs: 0,
};

export const KV_PREFIX = {
  card: "card:",
  rateIp: "rl:ip:",
  rateMachine: "rl:m:",
  rateKey: "rl:k:",
  rateAdmin: "rl:adm:",
  audit: "audit:",
  lock: "lock:card:",
} as const;

/** 限流/令牌中文错误文案 */
export const ERROR_TEXT = {
  rateLimited: "请求过于频繁，请稍后再试",
  invalidKey: "卡密无效",
  expired: "卡密已过期",
  banned: "卡密已被封禁",
  disabled: "卡密已被禁用",
  boundOther: "已在其他设备绑定，本机已失效",
  notActivated: "卡密未激活，请先激活",
  notConfigured: "服务端未完成安全配置",
} as const;

/* -------------------------------------------------------------------------- */
/*  Byte / Base64 / Hex / Constant-time helpers                               */
/* -------------------------------------------------------------------------- */

const encoder = new TextEncoder();

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(Math.floor(hex.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToB64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function b64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  const pad = clean.length % 4 === 0 ? "" : "=".repeat(4 - (clean.length % 4));
  const bin = atob(clean + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64urlEncode(bytes: Uint8Array): string {
  return bytesToB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function b64urlDecodeToBytes(input: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(input)) throw new Error("bad base64url");
  const pad = input.length % 4 === 0 ? "" : "=".repeat(4 - (input.length % 4));
  const bin = atob(input.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomHex(byteLen: number): string {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

/** 恒定时间字节比较（长度不同也会走完整个循环） */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  const len = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < len; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/** 恒定时间十六进制比较（用于卡密哈希比对） */
export function timingSafeEqualHex(a: string, b: string): boolean {
  const na = String(a ?? "").trim().toLowerCase();
  const nb = String(b ?? "").trim().toLowerCase();
  if (!/^[0-9a-f]*$/.test(na) || !/^[0-9a-f]*$/.test(nb)) return false;
  if (na.length % 2 !== 0 || nb.length % 2 !== 0) return false;
  return constantTimeEqual(hexToBytes(na), hexToBytes(nb));
}

/**
 * 恒定时间字符串比较：双方先做 SHA-256 成等长摘要，再逐字节 XOR 32 轮。
 * 用于 ADMIN_PASSWORD 校验（不比较原文长度、不用 ===）。
 */
export async function timingSafeEqualStr(a: string, b: string): Promise<boolean> {
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(String(a ?? ""))),
    crypto.subtle.digest("SHA-256", encoder.encode(String(b ?? ""))),
  ]);
  const ba = new Uint8Array(da);
  const bb = new Uint8Array(db);
  let diff = a.length ^ b.length;
  for (let i = 0; i < 32; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(text));
  return bytesToHex(new Uint8Array(digest));
}

/* -------------------------------------------------------------------------- */
/*  Key normalization / generation / hashing                                  */
/* -------------------------------------------------------------------------- */

/** 规范化卡密：去掉空格/连字符等非字母数字并转大写（与旧后台 id 计算方式一致） */
export function normalizeKey(raw: unknown): string {
  return String(raw ?? "")
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");
}

function hasPredictablePattern(normKey: string): boolean {
  // 同字符连续 4 个以上
  if (/(.)\1{3,}/.test(normKey)) return true;
  const idxOf = (ch: string) => KEY_ALPHABET.indexOf(ch);
  let run = 1;
  for (let i = 1; i < normKey.length; i++) {
    const prev = idxOf(normKey[i - 1]!);
    const cur = idxOf(normKey[i]!);
    if (prev >= 0 && cur >= 0 && Math.abs(cur - prev) === 1) {
      run += 1;
      if (run >= 3) return true;
    } else {
      run = 1;
    }
  }
  return false;
}

/**
 * 高熵卡密生成：24 个字符（6 组 XXXX-XXXX-...），30 字符无歧义字母表，
 * 拒绝采样保证无模偏差；并拒绝任何连续/重复模式。
 * 熵 ≈ 24 * log2(30) ≈ 117.8 bit。
 */
export function generateCardKey(): string {
  const alphabet = KEY_ALPHABET;
  const limit = 256 - (256 % alphabet.length); // 240，正好是 30 的整数倍
  for (let attempt = 0; attempt < 100; attempt++) {
    const chars: string[] = [];
    const buf = new Uint8Array(64);
    while (chars.length < KEY_LENGTH) {
      crypto.getRandomValues(buf);
      for (let i = 0; i < buf.length && chars.length < KEY_LENGTH; i++) {
        const b = buf[i]!;
        if (b < limit) chars.push(alphabet[b % alphabet.length]!);
      }
    }
    const groups: string[] = [];
    for (let g = 0; g < KEY_GROUPS; g++) {
      groups.push(chars.slice(g * KEY_GROUP_LEN, (g + 1) * KEY_GROUP_LEN).join(""));
    }
    const formatted = groups.join("-");
    if (!hasPredictablePattern(chars.join(""))) return formatted;
  }
  // 概率上不可能走到这里；保险起见直接返回最后一次随机结果
  const fallbackChars: string[] = [];
  const buf = new Uint8Array(KEY_LENGTH);
  while (fallbackChars.length < KEY_LENGTH) {
    crypto.getRandomValues(buf);
    for (const b of buf) {
      if (b < limit && fallbackChars.length < KEY_LENGTH) fallbackChars.push(alphabet[b % alphabet.length]!);
    }
  }
  return fallbackChars.join("").match(new RegExp(`.{${KEY_GROUP_LEN}}`, "g"))!.join("-");
}

const hmacKeyCache = new Map<string, CryptoKey>();

async function getHmacKey(pepper: string): Promise<CryptoKey> {
  let key = hmacKeyCache.get(pepper);
  if (!key) {
    key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(pepper),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    hmacKeyCache.set(pepper, key);
  }
  return key;
}

/** HMAC-SHA256(KEY_HMAC_PEPPER, "card-key:v1:" + normalizedKey) -> 64 位小写 hex */
export async function hashKey(pepper: string, normalizedKey: string): Promise<string> {
  const key = await getHmacKey(pepper);
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(`card-key:v1:${normalizedKey}`));
  return bytesToHex(new Uint8Array(sig));
}

/** 设备码哈希：SHA-256("license-machine:v1:" + machine) -> 64 位小写 hex */
export async function hashMachine(machine: string): Promise<string> {
  return sha256Hex(`license-machine:v1:${machine.trim()}`);
}

export function isValidMachine(machine: string): boolean {
  return typeof machine === "string" && machine.length >= 4 && machine.length <= 128 && /^[A-Za-z0-9._:@+-]+$/.test(machine);
}

/** 卡密在 KV 中的键：card:<HMAC 前 16 位 hex>（不含任何明文信息） */
export function cardKvKey(khPrefix16: string): string {
  return KV_PREFIX.card + khPrefix16;
}

/* -------------------------------------------------------------------------- */
/*  Ed25519 session token (Web Crypto)                                        */
/* -------------------------------------------------------------------------- */

export interface TokenPayload {
  /** key hash prefix（HMAC 前 16 位 hex） */
  kh: string;
  /** machine hash（64 位 hex） */
  mh: string;
  tier: string;
  perm: boolean;
  /** 过期时间（Unix 秒） */
  exp: number;
  /** 签发时间（Unix 秒） */
  iat: number;
  /** 令牌唯一 ID（32 位 hex） */
  jti: string;
}

export type TokenVerifyResult =
  | { valid: true; payload: TokenPayload }
  | { valid: false; error: string };

const TOKEN_HEADER = { alg: "Ed25519", typ: "MLT" } as const;
const ED25519_ALG = { name: "Ed25519" } as unknown as AlgorithmIdentifier;

const privKeyCache = new Map<string, CryptoKey>();
const pubKeyCache = new Map<string, CryptoKey>();

export async function importPrivateKey(pkcs8B64: string): Promise<CryptoKey> {
  let key = privKeyCache.get(pkcs8B64);
  if (!key) {
    key = await crypto.subtle.importKey("pkcs8", b64ToBytes(pkcs8B64), ED25519_ALG, false, ["sign"]);
    privKeyCache.set(pkcs8B64, key);
  }
  return key;
}

export async function importPublicKey(spkiB64: string): Promise<CryptoKey> {
  let key = pubKeyCache.get(spkiB64);
  if (!key) {
    key = await crypto.subtle.importKey("spki", b64ToBytes(spkiB64), ED25519_ALG, false, ["verify"]);
    pubKeyCache.set(spkiB64, key);
  }
  return key;
}

/** 用 Ed25519 私钥签发 token（header.payload.signature，均为 base64url） */
export async function signSessionToken(pkcs8B64: string, payload: TokenPayload): Promise<string> {
  const priv = await importPrivateKey(pkcs8B64);
  const headerPart = b64urlEncode(encoder.encode(JSON.stringify(TOKEN_HEADER)));
  const payloadPart = b64urlEncode(encoder.encode(JSON.stringify(payload)));
  const signingInput = `${headerPart}.${payloadPart}`;
  const sig = new Uint8Array(await crypto.subtle.sign(ED25519_ALG, priv, encoder.encode(signingInput)));
  return `${signingInput}.${b64urlEncode(sig)}`;
}

function decodeTokenParts(token: string):
  | { ok: true; headerPart: string; payloadPart: string; sigPart: string; payload: TokenPayload }
  | { ok: false; error: string } {
  if (typeof token !== "string" || token.length === 0 || token.length > 4096) {
    return { ok: false, error: "令牌格式错误" };
  }
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return { ok: false, error: "令牌格式错误" };
  }
  const [headerPart, payloadPart, sigPart] = parts as [string, string, string];
  try {
    const headerText = new TextDecoder().decode(b64urlDecodeToBytes(headerPart));
    const header = JSON.parse(headerText) as Record<string, unknown>;
    if (!header || header.alg !== "Ed25519" || header.typ !== "MLT") {
      return { ok: false, error: "令牌格式错误" };
    }
    const payloadText = new TextDecoder().decode(b64urlDecodeToBytes(payloadPart));
    const raw = JSON.parse(payloadText) as Record<string, unknown>;
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return { ok: false, error: "令牌内容无效" };
    }
    const { kh, mh, tier, perm, exp, iat, jti } = raw;
    const valid =
      typeof kh === "string" && /^[0-9a-f]{16}$/.test(kh) &&
      typeof mh === "string" && /^[0-9a-f]{64}$/.test(mh) &&
      typeof tier === "string" && tier.length > 0 && tier.length <= 32 &&
      typeof perm === "boolean" &&
      typeof exp === "number" && Number.isInteger(exp) && exp > 0 &&
      typeof iat === "number" && Number.isInteger(iat) && iat > 0 &&
      typeof jti === "string" && /^[0-9a-f]{16,64}$/.test(jti);
    if (!valid) return { ok: false, error: "令牌内容无效" };
    return {
      ok: true,
      headerPart,
      payloadPart,
      sigPart,
      payload: { kh, mh, tier, perm, exp, iat, jti } as TokenPayload,
    };
  } catch {
    return { ok: false, error: "令牌格式错误" };
  }
}

function validateTokenClaims(payload: TokenPayload, nowSec: number): TokenVerifyResult {
  if (payload.exp <= nowSec) return { valid: false, error: "令牌已过期" };
  if (payload.iat > nowSec + 300) return { valid: false, error: "令牌内容无效" };
  return { valid: true, payload };
}

/**
 * 客户端 / 离线工具使用：用 SPKI Base64 公钥验签（Web Crypto Ed25519）。
 */
export async function verifyTokenWithPublicKey(
  spkiB64: string,
  token: string,
  nowSec: number,
): Promise<TokenVerifyResult> {
  const decoded = decodeTokenParts(token);
  if (!decoded.ok) return { valid: false, error: decoded.error };
  try {
    const pub = await importPublicKey(spkiB64);
    let sigBytes: Uint8Array;
    try {
      sigBytes = b64urlDecodeToBytes(decoded.sigPart);
    } catch {
      return { valid: false, error: "令牌签名无效" };
    }
    if (sigBytes.length !== 64) return { valid: false, error: "令牌签名无效" };
    const signingInput = encoder.encode(`${decoded.headerPart}.${decoded.payloadPart}`);
    const ok = await crypto.subtle.verify(ED25519_ALG, pub, sigBytes, signingInput);
    if (!ok) return { valid: false, error: "令牌签名无效" };
    return validateTokenClaims(decoded.payload, nowSec);
  } catch {
    return { valid: false, error: "令牌签名无效" };
  }
}

/**
 * Worker 服务端使用：只有私钥时也能验签。
 * Ed25519 签名是确定性的（RFC 8032）：用私钥对 header.payload 重新签名，
 * 再与 token 第三段做恒定时间比较即可完成验签，无需额外部署公钥。
 */
export async function verifyTokenWithPrivateKey(
  pkcs8B64: string,
  token: string,
  nowSec: number,
): Promise<TokenVerifyResult> {
  const decoded = decodeTokenParts(token);
  if (!decoded.ok) return { valid: false, error: decoded.error };
  try {
    const priv = await importPrivateKey(pkcs8B64);
    let sigBytes: Uint8Array;
    try {
      sigBytes = b64urlDecodeToBytes(decoded.sigPart);
    } catch {
      return { valid: false, error: "令牌签名无效" };
    }
    if (sigBytes.length !== 64) return { valid: false, error: "令牌签名无效" };
    const signingInput = `${decoded.headerPart}.${decoded.payloadPart}`;
    const expected = new Uint8Array(await crypto.subtle.sign(ED25519_ALG, priv, encoder.encode(signingInput)));
    if (!constantTimeEqual(expected, sigBytes)) return { valid: false, error: "令牌签名无效" };
    return validateTokenClaims(decoded.payload, nowSec);
  } catch {
    return { valid: false, error: "令牌签名无效" };
  }
}

/* -------------------------------------------------------------------------- */
/*  Card record & storage                                                     */
/* -------------------------------------------------------------------------- */

export interface CardRecord {
  v: 1;
  /** 完整 HMAC-SHA256(pepper, normalizedKey)（64 hex） */
  kh: string;
  /** kh 前 12 位 hex（兼容旧后台 id） */
  id: string;
  /** 规范化卡密后 4 位（仅用于后台列表提示，不存完整卡密） */
  key_hint: string;
  tier: string;
  tier_label: string;
  duration_seconds: number;
  created: number;
  activated: number | null;
  expires: number | null;
  permanent: boolean;
  unbind_count: number;
  unbind_month: string;
  unbind_month_count: number;
  banned: boolean;
  disabled: boolean;
  banned_at: number | null;
  disabled_at: number | null;
  /** 绑定设备的哈希（hashMachine），未绑定为 null */
  machine: string | null;
  machine_bound_at: number | null;
  note: string;
  last_check: number | null;
  last_activate: number | null;
}

async function kvGetJson<T>(kv: KVNamespaceLike, key: string): Promise<T | null> {
  const raw = await kv.get(key);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

async function kvListAll(kv: KVNamespaceLike, prefix: string, max = 5000): Promise<string[]> {
  const names: string[] = [];
  let cursor: string | undefined;
  do {
    const page = await kv.list({ prefix, cursor, limit: 1000 });
    for (const k of page.keys) names.push(k.name);
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor && names.length < max);
  return names.slice(0, max);
}

async function saveCard(kv: KVNamespaceLike, rec: CardRecord): Promise<void> {
  // KV 键 = card:<kh 前 16 位>；值是完整记录（含完整哈希，绝无明文卡密）
  await kv.put(cardKvKey(rec.kh.slice(0, 16)), JSON.stringify(rec));
}

async function loadCardByFullHash(kv: KVNamespaceLike, kh: string): Promise<CardRecord | null> {
  const rec = await kvGetJson<CardRecord>(kv, cardKvKey(kh.slice(0, 16)));
  if (!rec) return null;
  if (!timingSafeEqualHex(rec.kh, kh)) return null;
  return rec;
}

async function findCardForAdmin(
  env: Env,
  body: Record<string, unknown>,
): Promise<CardRecord | null> {
  const rawKey = typeof body.key === "string" ? body.key.trim() : "";
  const pepper = env.KEY_HMAC_PEPPER ?? "";
  if (rawKey && !rawKey.startsWith("****") && pepper) {
    const norm = normalizeKey(rawKey);
    if (norm) {
      const kh = await hashKey(pepper, norm);
      const rec = await loadCardByFullHash(env.LICENSE_KV, kh);
      if (rec) return rec;
    }
  }
  const rawId = typeof body.id === "string" ? body.id.trim().toLowerCase() : "";
  if (rawId && /^[0-9a-f]{6,64}$/.test(rawId)) {
    const prefix = cardKvKey(rawId.slice(0, Math.min(16, rawId.length)));
    const names = await kvListAll(env.LICENSE_KV, prefix, 50);
    for (const name of names) {
      const rec = await kvGetJson<CardRecord>(env.LICENSE_KV, name);
      if (rec && (rec.id === rawId || rec.kh === rawId || rec.kh.startsWith(rawId))) return rec;
    }
  }
  return null;
}

function cardExpired(rec: CardRecord, nowMs: number): boolean {
  if (rec.permanent || rec.tier === "forever") return false;
  if (rec.activated == null) return false; // 未激活不按过期算，激活才开始计时
  if (rec.expires == null) return false;
  return rec.expires <= nowMs;
}

function isPermanentCard(rec: CardRecord): boolean {
  return rec.permanent || rec.tier === "forever";
}

function cardSuccessPayload(rec: CardRecord, nowMs: number): Record<string, unknown> {
  const permanent = isPermanentCard(rec);
  const remaining = permanent
    ? null
    : rec.expires != null
      ? Math.max(0, Math.ceil((rec.expires - nowMs) / 1000))
      : null;
  return {
    ok: true,
    tier: rec.tier,
    tier_label: rec.tier_label || TIERS[rec.tier]?.label || rec.tier,
    duration_seconds: rec.duration_seconds,
    permanent,
    remaining_seconds: remaining,
    expires: permanent || rec.expires == null ? null : new Date(rec.expires).toISOString(),
    created: new Date(rec.created).toISOString(),
    activated: rec.activated != null ? new Date(rec.activated).toISOString() : null,
    unbind_count: rec.unbind_count,
  };
}

function cardToAdminRow(rec: CardRecord, nowMs: number): Record<string, unknown> {
  const permanent = isPermanentCard(rec);
  const expired = cardExpired(rec, nowMs);
  const remaining = permanent
    ? null
    : rec.expires != null
      ? Math.max(0, Math.ceil((rec.expires - nowMs) / 1000))
      : null;
  return {
    id: rec.id,
    key_hint: rec.key_hint,
    key: "", // 服务端不保存明文卡密，绝不回传
    tier: rec.tier,
    tier_label: rec.tier_label,
    note: rec.note,
    permanent,
    expires: permanent || rec.expires == null ? null : new Date(rec.expires).toISOString(),
    created: new Date(rec.created).toISOString(),
    activated: rec.activated != null ? new Date(rec.activated).toISOString() : null,
    remaining_seconds: remaining,
    duration_seconds: rec.duration_seconds,
    unbind_count: rec.unbind_count,
    banned: rec.banned,
    disabled: rec.disabled,
    expired,
    bound: Boolean(rec.machine),
    machine: rec.machine ? rec.machine.slice(0, 12) : null,
    last_check: rec.last_check != null ? new Date(rec.last_check).toISOString() : null,
  };
}

/* -------------------------------------------------------------------------- */
/*  Rate limiting                                                             */
/* -------------------------------------------------------------------------- */

interface RateRecord {
  fails: number[];
  lockUntil: number;
}

interface RatePolicy {
  shortWindowMs: number;
  shortLimit: number;
  shortLockMs: number;
  longWindowMs: number;
  longLimit: number;
  longLockMs: number;
}

export interface RateResult {
  locked: boolean;
  retryAfter: number;
  lockTriggered: "short" | "long" | null;
  failCount: number;
}

export async function getActiveLock(
  kv: KVNamespaceLike,
  key: string,
  nowMs: number,
): Promise<{ locked: boolean; retryAfter: number }> {
  const rec = await kvGetJson<RateRecord>(kv, key);
  if (rec && typeof rec.lockUntil === "number" && rec.lockUntil > nowMs) {
    return { locked: true, retryAfter: Math.max(1, Math.ceil((rec.lockUntil - nowMs) / 1000)) };
  }
  return { locked: false, retryAfter: 0 };
}

export async function recordFailure(
  kv: KVNamespaceLike,
  key: string,
  nowMs: number,
  policy: RatePolicy = USER_RATE_POLICY,
): Promise<RateResult> {
  const rec = (await kvGetJson<RateRecord>(kv, key)) ?? { fails: [], lockUntil: 0 };
  const fails = (rec.fails ?? []).filter((t) => typeof t === "number" && nowMs - t < policy.longWindowMs);
  fails.push(nowMs);
  const inShort = fails.filter((t) => nowMs - t < policy.shortWindowMs).length;
  const inLong = fails.length;
  let lockUntil = typeof rec.lockUntil === "number" && rec.lockUntil > nowMs ? rec.lockUntil : 0;
  let lockTriggered: "short" | "long" | null = null;

  if (inLong >= policy.longLimit && policy.longLockMs > 0) {
    const candidate = nowMs + policy.longLockMs;
    if (candidate > lockUntil) {
      lockUntil = candidate;
      lockTriggered = "long";
    }
  }
  if (inShort >= policy.shortLimit && policy.shortLockMs > 0) {
    const candidate = nowMs + policy.shortLockMs;
    if (candidate > lockUntil) {
      lockUntil = candidate;
      lockTriggered = lockTriggered ?? "short";
    }
  }

  const ttlSeconds = Math.max(60, Math.ceil(Math.max(lockUntil - nowMs, policy.longWindowMs) / 1000) + 60);
  await kv.put(key, JSON.stringify({ fails, lockUntil } satisfies RateRecord), {
    expirationTtl: ttlSeconds,
  });

  return {
    locked: lockUntil > nowMs,
    retryAfter: lockUntil > nowMs ? Math.max(1, Math.ceil((lockUntil - nowMs) / 1000)) : 0,
    lockTriggered,
    failCount: inLong,
  };
}

/* -------------------------------------------------------------------------- */
/*  Audit log                                                                 */
/* -------------------------------------------------------------------------- */

export interface AuditEntry {
  ts: number;
  ts_iso: string;
  action: string;
  ip: string;
  detail: Record<string, unknown>;
}

/** 递归脱敏：任何密码/令牌/完整卡密都不会落入审计 KV */
export function sanitizeAuditDetail(input: unknown): unknown {
  if (Array.isArray(input)) return input.map(sanitizeAuditDetail);
  if (input && typeof input === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
      if (
        /pass(word)?/i.test(k) ||
        /secret/i.test(k) ||
        /token/i.test(k) ||
        /authorization/i.test(k) ||
        (/(^|_)key$/i.test(k) && !["key_id", "key_tail", "key_hint", "key_hint_masked"].includes(k))
      ) {
        out[k] = "***";
      } else {
        out[k] = sanitizeAuditDetail(v);
      }
    }
    return out;
  }
  if (typeof input === "string") {
    // 任何形如 XXXX-XXXX-XXXX-XXXX(+-XXXX) 的卡密全部打码
    return input
      .replace(/\b[A-Za-z0-9]{4}(?:-[A-Za-z0-9]{4}){2,}(?:-[A-Za-z0-9]{4})*\b/g, "****")
      .replace(/\b[A-Za-z0-9]{20,}\b/g, (m) => (/^[0-9a-f]{24,64}$/i.test(m) ? m : "****"));
  }
  return input;
}

export async function writeAudit(
  env: Env,
  nowMs: number,
  ipHash: string,
  action: string,
  detail: Record<string, unknown> = {},
): Promise<void> {
  const ts = Math.floor(nowMs);
  const key = `${KV_PREFIX.audit}${String(ts).padStart(16, "0")}:${randomHex(4)}`;
  const entry: AuditEntry = {
    ts,
    ts_iso: new Date(ts).toISOString(),
    action,
    ip: ipHash.slice(0, 16),
    detail: sanitizeAuditDetail(detail) as Record<string, unknown>,
  };
  await env.LICENSE_KV.put(key, JSON.stringify(entry), { expirationTtl: 30 * 24 * 60 * 60 });
}

/* -------------------------------------------------------------------------- */
/*  HTTP helpers                                                              */
/* -------------------------------------------------------------------------- */

type CorsHeaders = Record<string, string>;

function securityHeaders(cors: CorsHeaders, extra: Record<string, string> = {}): Headers {
  const headers = new Headers();
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store, no-cache, must-revalidate, private");
  headers.set("Pragma", "no-cache");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  for (const [k, v] of Object.entries(cors)) headers.set(k, v);
  for (const [k, v] of Object.entries(extra)) headers.set(k, v);
  return headers;
}

function jsonResponse(
  body: unknown,
  status = 200,
  cors: CorsHeaders = {},
  extra: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: securityHeaders(cors, extra),
  });
}

function rateLimitResponse(retryAfterSec: number, cors: CorsHeaders = {}): Response {
  const retry = Math.max(1, Math.ceil(retryAfterSec));
  return jsonResponse(
    { ok: false, error: ERROR_TEXT.rateLimited, retry_after: retry },
    429,
    cors,
    { "Retry-After": String(retry) },
  );
}

function corsHeadersFor(request: Request, env: Env): CorsHeaders {
  const raw = (env.CORS_ORIGINS ?? "").trim();
  if (!raw) return {};
  const allowed = raw.split(",").map((s) => s.trim()).filter(Boolean);
  if (allowed.includes("*")) return { "Access-Control-Allow-Origin": "*" };
  const origin = request.headers.get("origin") ?? "";
  if (origin && allowed.includes(origin)) {
    return { "Access-Control-Allow-Origin": origin, Vary: "Origin" };
  }
  return {};
}

function clientIp(request: Request): string {
  const cf = request.headers.get("cf-connecting-ip");
  if (cf && cf.trim()) return cf.trim();
  const xff = request.headers.get("x-forwarded-for");
  if (xff) {
    const first = xff.split(",")[0]?.trim();
    if (first) return first;
  }
  return "0.0.0.0";
}

type BodyReadResult =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; status: number; error: string };

async function readJsonBody(request: Request, limit: number): Promise<BodyReadResult> {
  const cl = request.headers.get("content-length");
  if (cl && /^\d+$/.test(cl) && Number(cl) > limit) {
    return { ok: false, status: 413, error: "请求体过大" };
  }
  if (!request.body) return { ok: false, status: 400, error: "请求格式错误" };
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > limit) {
        try {
          await reader.cancel();
        } catch {
          /* ignore */
        }
        return { ok: false, status: 413, error: "请求体过大" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, status: 400, error: "请求格式错误" };
  }
  if (total === 0) return { ok: false, status: 400, error: "请求格式错误" };
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(merged);
  } catch {
    return { ok: false, status: 400, error: "请求格式错误" };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, status: 400, error: "请求格式错误" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, status: 400, error: "请求格式错误" };
  }
  return { ok: true, data: parsed as Record<string, unknown> };
}

/* -------------------------------------------------------------------------- */
/*  Session token issuance                                                    */
/* -------------------------------------------------------------------------- */

function tokenTtlSeconds(env: Env): number {
  const n = Number(env.TOKEN_TTL_SECONDS);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_TOKEN_TTL_SECONDS;
  return Math.min(MAX_TOKEN_TTL_SECONDS, Math.max(60, Math.floor(n)));
}

async function issueSessionToken(
  env: Env,
  rec: CardRecord,
  khPrefix: string,
  mh: string,
  nowMs: number,
): Promise<{ token: string; exp: number }> {
  const iat = Math.floor(nowMs / 1000);
  let exp = iat + tokenTtlSeconds(env);
  const permanent = isPermanentCard(rec);
  if (!permanent && rec.expires != null) {
    // 令牌 TTL 绝不超过卡密本身到期时间
    exp = Math.min(exp, Math.floor(rec.expires / 1000));
  }
  const payload: TokenPayload = {
    kh: khPrefix,
    mh,
    tier: rec.tier,
    perm: permanent,
    exp,
    iat,
    jti: randomHex(16),
  };
  const token = await signSessionToken(env.ED25519_PRIVATE_KEY_PKCS8_B64!, payload);
  return { token, exp };
}

function secretsConfigured(env: Env): boolean {
  return Boolean(
    env.KEY_HMAC_PEPPER &&
      env.KEY_HMAC_PEPPER.length >= 16 &&
      env.ED25519_PRIVATE_KEY_PKCS8_B64 &&
      env.ED25519_PRIVATE_KEY_PKCS8_B64.length >= 32,
  );
}

async function acquireCardLock(kv: KVNamespaceLike, kh: string, nowMs: number): Promise<boolean> {
  const lockKey = KV_PREFIX.lock + kh.slice(0, 16);
  const existing = await kv.get(lockKey);
  if (existing) return false;
  // KV expirationTtl 最小 60 秒
  await kv.put(lockKey, String(nowMs), { expirationTtl: 60 });
  return true;
}

async function releaseCardLock(kv: KVNamespaceLike, kh: string): Promise<void> {
  await kv.delete(KV_PREFIX.lock + kh.slice(0, 16));
}

/* -------------------------------------------------------------------------- */
/*  User endpoints: /activate, /check, /unbind                                */
/* -------------------------------------------------------------------------- */

interface CardValidationFailure {
  ok: false;
  error: string;
  extra: Record<string, unknown>;
  count: boolean;
}

type CardValidation = { ok: true } | CardValidationFailure;

function validateCardForEndpoint(
  rec: CardRecord,
  endpoint: "/activate" | "/check" | "/unbind",
  mh: string,
  nowMs: number,
): CardValidation {
  if (rec.banned) return { ok: false, error: ERROR_TEXT.banned, extra: { banned: true }, count: false };
  if (rec.disabled) return { ok: false, error: ERROR_TEXT.disabled, extra: { disabled: true }, count: false };
  if (cardExpired(rec, nowMs)) return { ok: false, error: ERROR_TEXT.expired, extra: { expired: true }, count: false };

  if (endpoint === "/activate") {
    if (rec.machine && rec.machine !== mh) {
      return { ok: false, error: ERROR_TEXT.boundOther, extra: { bound: true }, count: true };
    }
    return { ok: true };
  }

  if (!rec.machine) {
    return {
      ok: false,
      error: endpoint === "/check" ? ERROR_TEXT.notActivated : "卡密尚未绑定设备",
      extra: {},
      count: false,
    };
  }
  if (rec.machine !== mh) {
    return { ok: false, error: ERROR_TEXT.boundOther, extra: { bound: true }, count: true };
  }
  return { ok: true };
}

async function handleUserEndpoint(
  endpoint: "/activate" | "/check" | "/unbind",
  request: Request,
  env: Env,
  nowMs: number,
  ipHash: string,
  cors: CorsHeaders,
): Promise<Response> {
  if (!secretsConfigured(env)) {
    return jsonResponse({ ok: false, error: ERROR_TEXT.notConfigured }, 500, cors);
  }
  const parsed = await readJsonBody(request, BODY_LIMIT_BYTES);
  if (!parsed.ok) {
    return jsonResponse({ ok: false, error: parsed.error }, parsed.status, cors);
  }
  const body = parsed.data;
  const rawKey = typeof body.key === "string" ? body.key : "";
  const rawMachine = typeof body.machine === "string" ? body.machine : "";
  const normKey = normalizeKey(rawKey);
  const machine = rawMachine.trim();
  if (!normKey) return jsonResponse({ ok: false, error: "请先填写卡密" }, 400, cors);
  if (!isValidMachine(machine)) return jsonResponse({ ok: false, error: "设备码无效" }, 400, cors);

  const pepper = env.KEY_HMAC_PEPPER!;
  const kh = await hashKey(pepper, normKey);
  const khPrefix = kh.slice(0, 16);
  const mh = await hashMachine(machine);

  const ipRateKey = KV_PREFIX.rateIp + ipHash;
  const machineRateKey = KV_PREFIX.rateMachine + mh;
  const keyRateKey = KV_PREFIX.rateKey + khPrefix;

  // 入口先查三个维度的锁
  let preLockRetry = 0;
  for (const rk of [ipRateKey, machineRateKey, keyRateKey]) {
    const lock = await getActiveLock(env.RATE_LIMIT_KV, rk, nowMs);
    if (lock.locked) preLockRetry = Math.max(preLockRetry, lock.retryAfter);
  }
  if (preLockRetry > 0) return rateLimitResponse(preLockRetry, cors);

  const fail = async (
    error: string,
    extra: Record<string, unknown> = {},
    options: { count?: boolean } = {},
  ): Promise<Response> => {
    if (options.count !== false) {
      const results = await Promise.all([
        recordFailure(env.RATE_LIMIT_KV, ipRateKey, nowMs, USER_RATE_POLICY),
        recordFailure(env.RATE_LIMIT_KV, machineRateKey, nowMs, USER_RATE_POLICY),
        recordFailure(env.RATE_LIMIT_KV, keyRateKey, nowMs, USER_RATE_POLICY),
      ]);
      const locked = results.filter((r) => r.locked);
      if (locked.length > 0) {
        const retry = Math.max(...locked.map((r) => r.retryAfter));
        const longTriggered = results.some((r) => r.lockTriggered === "long");
        const lockSeconds = Math.round(
          (longTriggered ? USER_RATE_POLICY.longLockMs : USER_RATE_POLICY.shortLockMs) / 1000,
        );
        await writeAudit(env, nowMs, ipHash, "user_lockout", {
          endpoint,
          scope: "ip+machine+key",
          ip: ipHash.slice(0, 16),
          machine: mh.slice(0, 12),
          key_id: khPrefix,
          fails: Math.max(...results.map((r) => r.failCount)),
          lock_seconds: lockSeconds,
          reason: error,
        });
        return rateLimitResponse(retry, cors);
      }
    }
    return jsonResponse({ ok: false, error, ...extra }, 200, cors);
  };

  // 卡密不存在 → 计一次失败（防爆破核心）
  let rec = await loadCardByFullHash(env.LICENSE_KV, kh);
  if (!rec) return fail(ERROR_TEXT.invalidKey);

  // 锁外快速校验，避免无效请求占用卡锁
  const preCheck = validateCardForEndpoint(rec, endpoint, mh, nowMs);
  if (!preCheck.ok) return fail(preCheck.error, preCheck.extra, { count: preCheck.count });

  // 单卡写锁（KV 最终一致，尽力而为；高并发强一致请改用 Durable Object，README 有说明）
  const locked = await acquireCardLock(env.LICENSE_KV, kh, nowMs);
  if (!locked) {
    return rateLimitResponse(2, cors);
  }
  try {
    // 锁内重读，保证 check/activate/unbind 状态转换基于最新记录
    rec = await loadCardByFullHash(env.LICENSE_KV, kh);
    if (!rec) return fail(ERROR_TEXT.invalidKey);
    const check = validateCardForEndpoint(rec, endpoint, mh, nowMs);
    if (!check.ok) return fail(check.error, check.extra, { count: check.count });

    if (endpoint === "/activate") {
      if (!rec.machine) {
        rec.machine = mh;
        rec.machine_bound_at = nowMs;
        if (rec.activated == null) {
          rec.activated = nowMs;
          if (!isPermanentCard(rec)) {
            if (!(rec.duration_seconds > 0)) {
              return jsonResponse({ ok: false, error: "卡密配置异常" }, 500, cors);
            }
            rec.expires = nowMs + rec.duration_seconds * 1000;
          } else {
            rec.expires = null;
          }
        } else if (!isPermanentCard(rec) && rec.expires == null) {
          rec.expires = nowMs + rec.duration_seconds * 1000;
        }
      } else if (rec.machine === mh && rec.activated == null) {
        // 极端情况：已绑定但未激活
        rec.activated = nowMs;
        if (!isPermanentCard(rec)) rec.expires = nowMs + rec.duration_seconds * 1000;
      }
      // 同机重复激活：幂等，不重置也不叠加到期时间
      rec.last_activate = nowMs;
      rec.last_check = nowMs;
      await saveCard(env.LICENSE_KV, rec);
      await clearUserRate(env, ipRateKey, machineRateKey, keyRateKey);
      const { token, exp } = await issueSessionToken(env, rec, khPrefix, mh, nowMs);
      return jsonResponse({ ...cardSuccessPayload(rec, nowMs), token, token_exp: exp }, 200, cors);
    }

    if (endpoint === "/check") {
      rec.last_check = nowMs;
      await saveCard(env.LICENSE_KV, rec);
      await clearUserRate(env, ipRateKey, machineRateKey, keyRateKey);
      const { token, exp } = await issueSessionToken(env, rec, khPrefix, mh, nowMs);
      return jsonResponse({ ...cardSuccessPayload(rec, nowMs), token, token_exp: exp }, 200, cors);
    }

    // /unbind：本人解绑（每次扣 1 小时，按 UTC 自然月最多 10 次）
    const period = new Date(nowMs).toISOString().slice(0, 7);
    const monthCount = rec.unbind_month === period ? rec.unbind_month_count ?? 0 : 0;
    const maxPerMonth = maxUnbindPerMonth(env);
    if (monthCount >= maxPerMonth) {
      return jsonResponse(
        { ok: false, error: `本月解绑次数已用完（每月最多 ${maxPerMonth} 次）` },
        200,
        cors,
      );
    }
    const costSeconds = unbindCostSeconds(env);
    rec.unbind_count = (rec.unbind_count ?? 0) + 1;
    rec.unbind_month = period;
    rec.unbind_month_count = monthCount + 1;
    if (!isPermanentCard(rec) && rec.expires != null && costSeconds > 0) {
      rec.expires = rec.expires - costSeconds * 1000;
    }
    rec.machine = null;
    rec.machine_bound_at = null;
    await saveCard(env.LICENSE_KV, rec);
    await clearUserRate(env, ipRateKey, machineRateKey, keyRateKey);
    await writeAudit(env, nowMs, ipHash, "user_unbind", {
      key_id: khPrefix,
      unbind_count: rec.unbind_count,
      month_count: rec.unbind_month_count,
      cost_seconds: costSeconds,
    });
    return jsonResponse({ ...cardSuccessPayload(rec, nowMs) }, 200, cors);
  } finally {
    await releaseCardLock(env.LICENSE_KV, kh);
  }
}

async function clearUserRate(env: Env, ...keys: string[]): Promise<void> {
  await Promise.all(keys.map((k) => env.RATE_LIMIT_KV.delete(k)));
}

function maxUnbindPerMonth(env: Env): number {
  const n = Number(env.MAX_UNBIND_PER_MONTH);
  if (!Number.isFinite(n) || n < 0) return DEFAULT_MAX_UNBIND_PER_MONTH;
  return Math.floor(n);
}

function unbindCostSeconds(env: Env): number {
  const n = Number(env.UNBIND_COST_SECONDS);
  if (!Number.isFinite(n) || n < 0) return DEFAULT_UNBIND_COST_SECONDS;
  return Math.floor(n);
}

/* -------------------------------------------------------------------------- */
/*  Protected server config endpoint: POST /v1/config                         */
/* -------------------------------------------------------------------------- */

function defaultServerConfig(): Record<string, unknown> {
  return {
    version: "v1",
    min_client_version: "0.11.2",
    prompts: [
      {
        id: "cinematic_hero",
        title: "电影感开场",
        text: "9:16 竖屏，清晨海边椰林，人物手持手机自拍视角，轻柔海风，自然光，浅景深，4K。",
      },
      {
        id: "product_closeup",
        title: "产品特写",
        text: "桌面微距特写，缓慢推近镜头，柔光箱布光，背景虚化，质感清晰。",
      },
    ],
    presets: [
      { id: "vertical_9x16", ratio: "9:16", fps: 30, duration_seconds: 12 },
      { id: "landscape_16x9", ratio: "16:9", fps: 30, duration_seconds: 16 },
    ],
    vip: {
      tier: "VIP",
      features: ["高价值提示词库", "高级预设", "云端同步配置"],
    },
  };
}

function parseServerConfig(raw: string | undefined): Record<string, unknown> {
  if (raw && raw.trim()) {
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      /* fallthrough to default */
    }
  }
  return defaultServerConfig();
}

async function handleConfigEndpoint(
  request: Request,
  env: Env,
  nowMs: number,
  ipHash: string,
  cors: CorsHeaders,
): Promise<Response> {
  if (!secretsConfigured(env)) {
    return jsonResponse({ ok: false, error: ERROR_TEXT.notConfigured }, 500, cors);
  }
  const parsed = await readJsonBody(request, BODY_LIMIT_BYTES);
  if (!parsed.ok) return jsonResponse({ ok: false, error: parsed.error }, parsed.status, cors);
  const body = parsed.data;

  const ipRateKey = KV_PREFIX.rateIp + ipHash;
  const lock = await getActiveLock(env.RATE_LIMIT_KV, ipRateKey, nowMs);
  if (lock.locked) return rateLimitResponse(lock.retryAfter, cors);

  const fail = async (
    error: string,
    extra: Record<string, unknown> = {},
    status = 401,
    count = true,
  ): Promise<Response> => {
    if (count) {
      const res = await recordFailure(env.RATE_LIMIT_KV, ipRateKey, nowMs, USER_RATE_POLICY);
      if (res.locked) {
        const lockSeconds = Math.round(
          (res.lockTriggered === "long" ? USER_RATE_POLICY.longLockMs : USER_RATE_POLICY.shortLockMs) / 1000,
        );
        await writeAudit(env, nowMs, ipHash, "user_lockout", {
          endpoint: "/v1/config",
          scope: "ip",
          ip: ipHash.slice(0, 16),
          fails: res.failCount,
          lock_seconds: lockSeconds,
          reason: error,
        });
        return rateLimitResponse(res.retryAfter, cors);
      }
    }
    return jsonResponse({ ok: false, error, ...extra }, status, cors);
  };

  let token = typeof body.token === "string" ? body.token.trim() : "";
  const authHeader = request.headers.get("authorization") ?? "";
  if (!token && /^Bearer\s+/i.test(authHeader)) {
    token = authHeader.replace(/^Bearer\s+/i, "").trim();
  }
  if (!token) return fail("缺少令牌");
  const rawMachine = typeof body.machine === "string" ? body.machine.trim() : "";
  if (!isValidMachine(rawMachine)) return jsonResponse({ ok: false, error: "设备码无效" }, 400, cors);
  const mh = await hashMachine(rawMachine);

  const nowSec = Math.floor(nowMs / 1000);
  const verified = await verifyTokenWithPrivateKey(env.ED25519_PRIVATE_KEY_PKCS8_B64!, token, nowSec);
  if (!verified.valid) {
    return fail(verified.error === "令牌已过期" ? "令牌已过期" : "令牌无效");
  }
  const payload = verified.payload;
  if (payload.mh !== mh) {
    return fail(ERROR_TEXT.boundOther, { bound: true });
  }

  // 回查 KV：被删除 / 封禁 / 禁用 / 到期 / 改绑的卡密，旧令牌立即失效
  const rec = await kvGetJson<CardRecord>(env.LICENSE_KV, cardKvKey(payload.kh));
  if (!rec || !timingSafeEqualHex(rec.kh.slice(0, 16), payload.kh)) {
    return fail(ERROR_TEXT.invalidKey);
  }
  if (rec.banned) return fail(ERROR_TEXT.banned, { banned: true }, 403, false);
  if (rec.disabled) return fail(ERROR_TEXT.disabled, { disabled: true }, 403, false);
  if (cardExpired(rec, nowMs)) return fail(ERROR_TEXT.expired, { expired: true }, 401, false);
  if (!rec.machine || rec.machine !== mh || payload.mh !== rec.machine) {
    return fail(ERROR_TEXT.boundOther, { bound: true });
  }

  await env.RATE_LIMIT_KV.delete(ipRateKey);
  const permanent = isPermanentCard(rec);
  return jsonResponse(
    {
      ok: true,
      tier: rec.tier,
      tier_label: rec.tier_label || TIERS[rec.tier]?.label || rec.tier,
      permanent,
      expires: permanent || rec.expires == null ? null : new Date(rec.expires).toISOString(),
      token_exp: payload.exp,
      config: parseServerConfig(env.SERVER_CONFIG_JSON),
    },
    200,
    cors,
  );
}

/* -------------------------------------------------------------------------- */
/*  Admin endpoints                                                           */
/* -------------------------------------------------------------------------- */

const ADMIN_ACTIONS = new Set([
  "create",
  "list",
  "extend",
  "reduce",
  "ban",
  "disable",
  "reset_machine",
  "delete",
  "audit",
  "import",
]);

export function adminBasePath(env: Env): string {
  const raw = (env.ADMIN_PATH_PREFIX ?? "").trim();
  if (!raw) return DEFAULT_ADMIN_PATH;
  let p = raw.startsWith("/") ? raw : `/${raw}`;
  p = p.replace(/\/+$/, "");
  return p || DEFAULT_ADMIN_PATH;
}

export function isIpAllowed(ip: string, allowlistRaw: string): boolean {
  const entries = allowlistRaw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (entries.length === 0) return true;
  for (const entry of entries) {
    if (entry === "*") return true;
    if (entry === ip) return true;
    if (entry.includes("/") && matchIpv4Cidr(ip, entry)) return true;
  }
  return false;
}

function matchIpv4Cidr(ip: string, cidr: string): boolean {
  const [base, bitsRaw] = cidr.split("/");
  if (!base || !bitsRaw) return false;
  const bits = Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const ipNum = ipv4ToInt(ip);
  const baseNum = ipv4ToInt(base);
  if (ipNum == null || baseNum == null) return false;
  if (bits === 0) return true;
  const mask = bits === 32 ? 0xffffffff : (~((1 << (32 - bits)) - 1)) >>> 0;
  return (ipNum & mask) === (baseNum & mask);
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  let out = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    out = (out << 8) | n;
  }
  return out >>> 0;
}

async function handleAdminRequest(
  action: string,
  request: Request,
  env: Env,
  nowMs: number,
  ip: string,
  ipHash: string,
  cors: CorsHeaders,
): Promise<Response> {
  const limit = action === "import" ? IMPORT_BODY_LIMIT_BYTES : BODY_LIMIT_BYTES;
  const parsed = await readJsonBody(request, limit);
  if (!parsed.ok) return jsonResponse({ ok: false, error: parsed.error }, parsed.status, cors);
  const body = parsed.data;

  // 可选 IP 白名单
  const allowlist = (env.ADMIN_IP_ALLOWLIST ?? "").trim();
  if (allowlist && !isIpAllowed(ip, allowlist)) {
    await writeAudit(env, nowMs, ipHash, "admin_denied", { action, reason: "ip_not_allowed" });
    return jsonResponse({ ok: false, error: "禁止访问" }, 403, cors);
  }

  // 未配置密码/胡椒则拒绝服务（fail closed）
  if (!env.ADMIN_PASSWORD || env.ADMIN_PASSWORD.length < 8) {
    return jsonResponse({ ok: false, error: ERROR_TEXT.notConfigured }, 500, cors);
  }
  const needsPepper = action !== "list" && action !== "audit";
  if (needsPepper && (!env.KEY_HMAC_PEPPER || env.KEY_HMAC_PEPPER.length < 16)) {
    return jsonResponse({ ok: false, error: ERROR_TEXT.notConfigured }, 500, cors);
  }

  const adminRateKey = KV_PREFIX.rateAdmin + ipHash;
  const lock = await getActiveLock(env.RATE_LIMIT_KV, adminRateKey, nowMs);
  if (lock.locked) return rateLimitResponse(lock.retryAfter, cors);

  const providedHeader = request.headers.get("x-admin-password") ?? "";
  const providedBody = typeof body.admin_password === "string" ? body.admin_password : "";
  const provided = providedHeader || providedBody;
  const passwordOk = provided.length > 0 && (await timingSafeEqualStr(provided, env.ADMIN_PASSWORD));

  if (!passwordOk) {
    const res = await recordFailure(env.RATE_LIMIT_KV, adminRateKey, nowMs, ADMIN_RATE_POLICY);
    if (res.locked) {
      await writeAudit(env, nowMs, ipHash, "admin_lockout", {
        action,
        fails: res.failCount,
        lock_seconds: Math.round(ADMIN_RATE_POLICY.shortLockMs / 1000),
      });
      return rateLimitResponse(res.retryAfter, cors);
    }
    await writeAudit(env, nowMs, ipHash, "admin_auth_failed", { action, fails: res.failCount });
    return jsonResponse({ ok: false, error: "后台密码错误" }, 401, cors);
  }
  await env.RATE_LIMIT_KV.delete(adminRateKey);

  switch (action) {
    case "create":
      return adminCreate(env, body, nowMs, ipHash, cors);
    case "list":
      return adminList(env, nowMs, cors);
    case "extend":
      return adminExtend(env, body, nowMs, ipHash, cors);
    case "reduce":
      return adminReduce(env, body, nowMs, ipHash, cors);
    case "ban":
      return adminToggleFlag(env, body, nowMs, ipHash, cors, "ban");
    case "disable":
      return adminToggleFlag(env, body, nowMs, ipHash, cors, "disable");
    case "reset_machine":
      return adminResetMachine(env, body, nowMs, ipHash, cors);
    case "delete":
      return adminDelete(env, body, nowMs, ipHash, cors);
    case "audit":
      return adminAudit(env, body, nowMs, cors);
    case "import":
      return adminImport(env, body, nowMs, ipHash, cors);
    default:
      return jsonResponse({ ok: false, error: "接口不存在" }, 404, cors);
  }
}

function parseTier(body: Record<string, unknown>, allowCustomDuration: boolean): { ok: true; tier: string; label: string; seconds: number; permanent: boolean } | { ok: false; error: string } {
  const tier = String(body.tier ?? "").trim();
  const def = TIERS[tier];
  if (!def) return { ok: false, error: "不支持的档位" };
  let seconds = def.seconds;
  if (tier === "custom") {
    if (!allowCustomDuration) return { ok: false, error: "该操作不支持自定义档位" };
    const n = Number(body.duration_seconds);
    if (!Number.isFinite(n) || n < 60 || n > 10 * 365 * 86400) {
      return { ok: false, error: "自定义档位需提供 60 秒–10 年的 duration_seconds" };
    }
    seconds = Math.floor(n);
  }
  return { ok: true, tier, label: def.label, seconds, permanent: Boolean(def.permanent) };
}

async function adminCreate(
  env: Env,
  body: Record<string, unknown>,
  nowMs: number,
  ipHash: string,
  cors: CorsHeaders,
): Promise<Response> {
  const tierInfo = parseTier(body, true);
  if (!tierInfo.ok) return jsonResponse({ ok: false, error: tierInfo.error }, 200, cors);
  const countRaw = Number(body.count);
  const count = Number.isInteger(countRaw) ? countRaw : 0;
  if (count < 1 || count > MAX_CREATE_COUNT) {
    return jsonResponse({ ok: false, error: `生成数量须为 1–${MAX_CREATE_COUNT} 的整数` }, 200, cors);
  }
  const note = String(body.note ?? "").trim().slice(0, 200);
  const pepper = env.KEY_HMAC_PEPPER!;
  const keys: string[] = [];
  const records: CardRecord[] = [];
  const seen = new Set<string>();

  for (let i = 0; i < count; i++) {
    let key = "";
    let norm = "";
    let kh = "";
    for (let attempt = 0; attempt < 20; attempt++) {
      key = generateCardKey();
      norm = normalizeKey(key);
      kh = await hashKey(pepper, norm);
      const prefix = kh.slice(0, 16);
      if (!seen.has(prefix)) {
        seen.add(prefix);
        break;
      }
    }
    const rec: CardRecord = {
      v: 1,
      kh,
      id: kh.slice(0, 12),
      key_hint: norm.slice(-4),
      tier: tierInfo.tier,
      tier_label: tierInfo.label,
      duration_seconds: tierInfo.permanent ? 0 : tierInfo.seconds,
      created: nowMs,
      activated: null,
      expires: null,
      permanent: tierInfo.permanent,
      unbind_count: 0,
      unbind_month: "",
      unbind_month_count: 0,
      banned: false,
      disabled: false,
      banned_at: null,
      disabled_at: null,
      machine: null,
      machine_bound_at: null,
      note,
      last_check: null,
      last_activate: null,
    };
    keys.push(key);
    records.push(rec);
  }

  for (const rec of records) await saveCard(env.LICENSE_KV, rec);
  await writeAudit(env, nowMs, ipHash, "admin_create", {
    count,
    tier: tierInfo.tier,
    note,
    key_ids: records.map((r) => r.id),
  });
  return jsonResponse({ ok: true, keys }, 200, cors);
}

async function adminList(env: Env, nowMs: number, cors: CorsHeaders): Promise<Response> {
  const names = await kvListAll(env.LICENSE_KV, KV_PREFIX.card, 5000);
  const rows: Array<Record<string, unknown>> = [];
  for (const name of names) {
    const rec = await kvGetJson<CardRecord>(env.LICENSE_KV, name);
    if (rec) rows.push(cardToAdminRow(rec, nowMs));
  }
  rows.sort((a, b) => String(b.created).localeCompare(String(a.created)));
  return jsonResponse({ ok: true, rows }, 200, cors);
}

async function adminExtend(
  env: Env,
  body: Record<string, unknown>,
  nowMs: number,
  ipHash: string,
  cors: CorsHeaders,
): Promise<Response> {
  const tierInfo = parseTier(body, true);
  if (!tierInfo.ok) return jsonResponse({ ok: false, error: tierInfo.error }, 200, cors);
  if (!body.key && !body.id) return jsonResponse({ ok: false, error: "缺少卡密参数" }, 200, cors);
  const rec = await findCardForAdmin(env, body);
  if (!rec) return jsonResponse({ ok: false, error: "卡密不存在" }, 200, cors);

  if (tierInfo.permanent) {
    rec.permanent = true;
    rec.tier = "forever";
    rec.tier_label = TIERS.forever!.label;
    rec.expires = null;
    rec.duration_seconds = 0;
  } else if (!isPermanentCard(rec)) {
    rec.duration_seconds += tierInfo.seconds;
    if (rec.activated != null) {
      if (rec.expires != null) {
        // 未过期：在原到期时间上顺延；已过期：从当前时间重新起算
        rec.expires = (rec.expires > nowMs ? rec.expires : nowMs) + tierInfo.seconds * 1000;
      } else {
        rec.expires = nowMs + rec.duration_seconds * 1000;
      }
    }
  }
  await saveCard(env.LICENSE_KV, rec);
  await writeAudit(env, nowMs, ipHash, "admin_extend", {
    key_id: rec.id,
    tier: tierInfo.tier,
    added_seconds: tierInfo.seconds,
  });
  return jsonResponse({ ok: true, row: cardToAdminRow(rec, nowMs) }, 200, cors);
}

async function adminReduce(
  env: Env,
  body: Record<string, unknown>,
  nowMs: number,
  ipHash: string,
  cors: CorsHeaders,
): Promise<Response> {
  const tierInfo = parseTier(body, true);
  if (!tierInfo.ok) return jsonResponse({ ok: false, error: tierInfo.error }, 200, cors);
  if (!body.key && !body.id) return jsonResponse({ ok: false, error: "缺少卡密参数" }, 200, cors);
  const rec = await findCardForAdmin(env, body);
  if (!rec) return jsonResponse({ ok: false, error: "卡密不存在" }, 200, cors);

  if (isPermanentCard(rec)) {
    if (body.confirm_permanent !== true) {
      return jsonResponse(
        { ok: false, error: "永久卡减时间需要确认（confirm_permanent=true）" },
        200,
        cors,
      );
    }
    rec.permanent = false;
    rec.tier = "custom";
    rec.tier_label = "自定义";
    if (tierInfo.permanent) {
      // 扣光：立即到期
      rec.duration_seconds = 0;
      rec.activated = rec.activated ?? nowMs;
      rec.expires = nowMs - 1000;
    } else {
      // 永久卡按星耀·1年（365 天）折算剩余再扣，转为有限卡
      const remainingSec = Math.max(0, 365 * 86400 - tierInfo.seconds);
      rec.duration_seconds = remainingSec;
      if (rec.activated != null) {
        rec.expires = nowMs + remainingSec * 1000;
      } else {
        rec.expires = null;
      }
    }
  } else if (tierInfo.permanent) {
    rec.duration_seconds = 0;
    if (rec.activated != null) rec.expires = nowMs - 1000;
    if (rec.tier === "forever") {
      rec.tier = "custom";
      rec.tier_label = "自定义";
    }
  } else {
    rec.duration_seconds = Math.max(0, rec.duration_seconds - tierInfo.seconds);
    if (rec.activated != null && rec.expires != null) {
      rec.expires = Math.max(rec.activated, rec.expires - tierInfo.seconds * 1000);
    }
  }
  await saveCard(env.LICENSE_KV, rec);
  await writeAudit(env, nowMs, ipHash, "admin_reduce", {
    key_id: rec.id,
    tier: tierInfo.tier,
    confirm_permanent: body.confirm_permanent === true,
  });
  return jsonResponse({ ok: true, row: cardToAdminRow(rec, nowMs) }, 200, cors);
}

async function adminToggleFlag(
  env: Env,
  body: Record<string, unknown>,
  nowMs: number,
  ipHash: string,
  cors: CorsHeaders,
  flag: "ban" | "disable",
): Promise<Response> {
  if (!body.key && !body.id) return jsonResponse({ ok: false, error: "缺少卡密参数" }, 200, cors);
  const rec = await findCardForAdmin(env, body);
  if (!rec) return jsonResponse({ ok: false, error: "卡密不存在" }, 200, cors);
  if (flag === "ban") {
    rec.banned = !rec.banned;
    rec.banned_at = rec.banned ? nowMs : null;
  } else {
    rec.disabled = !rec.disabled;
    rec.disabled_at = rec.disabled ? nowMs : null;
  }
  await saveCard(env.LICENSE_KV, rec);
  await writeAudit(env, nowMs, ipHash, flag === "ban" ? "admin_ban" : "admin_disable", {
    key_id: rec.id,
    key_tail: `****${rec.key_hint}`,
    banned: rec.banned,
    disabled: rec.disabled,
  });
  return flag === "ban"
    ? jsonResponse({ ok: true, banned: rec.banned }, 200, cors)
    : jsonResponse({ ok: true, disabled: rec.disabled }, 200, cors);
}

async function adminResetMachine(
  env: Env,
  body: Record<string, unknown>,
  nowMs: number,
  ipHash: string,
  cors: CorsHeaders,
): Promise<Response> {
  if (!body.key && !body.id) return jsonResponse({ ok: false, error: "缺少卡密参数" }, 200, cors);
  const rec = await findCardForAdmin(env, body);
  if (!rec) return jsonResponse({ ok: false, error: "卡密不存在" }, 200, cors);
  rec.machine = null;
  rec.machine_bound_at = null;
  // 不扣时长、不计解绑次数
  await saveCard(env.LICENSE_KV, rec);
  await writeAudit(env, nowMs, ipHash, "admin_reset_machine", { key_id: rec.id });
  return jsonResponse({ ok: true }, 200, cors);
}

async function adminDelete(
  env: Env,
  body: Record<string, unknown>,
  nowMs: number,
  ipHash: string,
  cors: CorsHeaders,
): Promise<Response> {
  if (!body.key && !body.id) return jsonResponse({ ok: false, error: "缺少卡密参数" }, 200, cors);
  const rec = await findCardForAdmin(env, body);
  if (!rec) return jsonResponse({ ok: false, error: "卡密不存在" }, 200, cors);
  await env.LICENSE_KV.delete(cardKvKey(rec.kh.slice(0, 16)));
  await writeAudit(env, nowMs, ipHash, "admin_delete", {
    key_id: rec.id,
    key_tail: `****${rec.key_hint}`,
    tier: rec.tier,
  });
  return jsonResponse({ ok: true }, 200, cors);
}

async function adminAudit(
  env: Env,
  body: Record<string, unknown>,
  _nowMs: number,
  cors: CorsHeaders,
): Promise<Response> {
  const limitRaw = Number(body.limit);
  const limit = Number.isFinite(limitRaw) && limitRaw > 0 ? Math.min(500, Math.floor(limitRaw)) : 100;
  const names = await kvListAll(env.LICENSE_KV, KV_PREFIX.audit, 5000);
  const entries: AuditEntry[] = [];
  for (const name of names) {
    const entry = await kvGetJson<AuditEntry>(env.LICENSE_KV, name);
    if (entry) entries.push(entry);
  }
  entries.sort((a, b) => b.ts - a.ts);
  return jsonResponse({ ok: true, entries: entries.slice(0, limit) }, 200, cors);
}

function parseFlexibleTime(value: unknown): number | null {
  if (value == null || value === "") return null;
  if (typeof value === "number" && Number.isFinite(value)) {
    return value > 1e12 ? Math.round(value) : Math.round(value * 1000);
  }
  const text = String(value).trim();
  if (!text) return null;
  if (/^\d+(\.\d+)?$/.test(text)) {
    const n = Number(text);
    if (!Number.isFinite(n)) return null;
    return n > 1e12 ? Math.round(n) : Math.round(n * 1000);
  }
  const ms = Date.parse(text.replace(" ", "T"));
  return Number.isFinite(ms) ? ms : null;
}

/** 旧服务器卡密迁移：只接收明文 key 并在写入前立刻哈希，KV 仍只存哈希 */
async function adminImport(
  env: Env,
  body: Record<string, unknown>,
  nowMs: number,
  ipHash: string,
  cors: CorsHeaders,
): Promise<Response> {
  const cards = Array.isArray(body.cards) ? body.cards : null;
  if (!cards) return jsonResponse({ ok: false, error: "缺少 cards 数组" }, 200, cors);
  if (cards.length > MAX_IMPORT_CARDS) {
    return jsonResponse({ ok: false, error: `单次最多导入 ${MAX_IMPORT_CARDS} 张卡` }, 200, cors);
  }
  const overwrite = body.overwrite === true;
  const pepper = env.KEY_HMAC_PEPPER!;
  let imported = 0;
  let skipped = 0;
  const errors: Array<{ index: number; error: string }> = [];
  const importedIds: string[] = [];

  for (let i = 0; i < cards.length; i++) {
    const item = cards[i];
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      errors.push({ index: i, error: "条目格式错误" });
      continue;
    }
    const card = item as Record<string, unknown>;
    const norm = normalizeKey(card.key);
    if (!norm) {
      errors.push({ index: i, error: "缺少卡密" });
      continue;
    }
    const tierInfo = parseTier(card, true);
    if (!tierInfo.ok) {
      errors.push({ index: i, error: tierInfo.error });
      continue;
    }
    const kh = await hashKey(pepper, norm);
    const kvKey = cardKvKey(kh.slice(0, 16));
    if (!overwrite && (await env.LICENSE_KV.get(kvKey))) {
      skipped += 1;
      continue;
    }
    const created = parseFlexibleTime(card.created) ?? nowMs;
    const activated = parseFlexibleTime(card.activated);
    let expires = parseFlexibleTime(card.expires);
    const permanent = tierInfo.permanent || card.permanent === true;
    if (permanent) expires = null;
    const durationSec = (() => {
      const n = Number(card.duration_seconds);
      if (Number.isFinite(n) && n >= 0) return Math.floor(n);
      return permanent ? 0 : tierInfo.seconds;
    })();
    let machineHash: string | null = null;
    if (typeof card.machine === "string" && card.machine.trim()) {
      const rawMachine = card.machine.trim();
      machineHash = isValidMachine(rawMachine) ? await hashMachine(rawMachine) : null;
      // 也接受已经是 64 位十六进制哈希的值（旧库导出）
      if (!machineHash && /^[0-9a-f]{64}$/i.test(rawMachine)) machineHash = rawMachine.toLowerCase();
    }
    const rec: CardRecord = {
      v: 1,
      kh,
      id: kh.slice(0, 12),
      key_hint: norm.slice(-4),
      tier: tierInfo.tier,
      tier_label: tierInfo.label,
      duration_seconds: durationSec,
      created,
      activated,
      expires,
      permanent,
      unbind_count: Number.isFinite(Number(card.unbind_count)) ? Math.max(0, Math.floor(Number(card.unbind_count))) : 0,
      unbind_month: "",
      unbind_month_count: 0,
      banned: card.banned === true,
      disabled: card.disabled === true,
      banned_at: card.banned === true ? nowMs : null,
      disabled_at: card.disabled === true ? nowMs : null,
      machine: machineHash,
      machine_bound_at: machineHash ? nowMs : null,
      note: String(card.note ?? "").slice(0, 200),
      last_check: null,
      last_activate: null,
    };
    await saveCard(env.LICENSE_KV, rec);
    imported += 1;
    importedIds.push(rec.id);
  }

  await writeAudit(env, nowMs, ipHash, "admin_import", {
    imported,
    skipped,
    errors: errors.length,
    key_ids: importedIds.slice(0, 50),
  });
  return jsonResponse({ ok: true, imported, skipped, errors }, 200, cors);
}

/* -------------------------------------------------------------------------- */
/*  Main router                                                               */
/* -------------------------------------------------------------------------- */

function normalizePath(pathname: string): string {
  const trimmed = pathname.replace(/\/+$/, "");
  return trimmed || "/";
}

/**
 * 核心请求处理（测试可注入 nowFn 控制时钟）。
 */
export async function handleRequest(
  request: Request,
  env: Env,
  _ctx?: ExecutionContextLike,
  nowFn: () => number = () => Date.now(),
): Promise<Response> {
  const nowMs = nowFn();
  const url = new URL(request.url);
  const path = normalizePath(url.pathname);
  const method = request.method.toUpperCase();
  const cors = corsHeadersFor(request, env);

  if (method === "OPTIONS") {
    const extra: Record<string, string> = { Allow: "POST, OPTIONS" };
    if (cors["Access-Control-Allow-Origin"]) {
      extra["Access-Control-Allow-Methods"] = "POST, OPTIONS";
      extra["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Admin-Password";
      extra["Access-Control-Max-Age"] = "600";
    }
    return new Response(null, { status: 204, headers: securityHeaders(cors, extra) });
  }

  if (path === "/healthz") {
    if (method !== "GET") return jsonResponse({ ok: false, error: "请使用 GET 请求" }, 405, cors);
    return jsonResponse({ ok: true, service: "license-server-hardened", time: new Date(nowMs).toISOString() }, 200, cors);
  }

  const ip = clientIp(request);
  const ipHash = await sha256Hex(`ip:v1:${ip}`);

  if (path === "/activate" || path === "/check" || path === "/unbind") {
    if (method !== "POST") return jsonResponse({ ok: false, error: "请使用 POST 请求" }, 405, cors);
    return handleUserEndpoint(path, request, env, nowMs, ipHash, cors);
  }

  if (path === "/v1/config") {
    if (method !== "POST") return jsonResponse({ ok: false, error: "请使用 POST 请求" }, 405, cors);
    return handleConfigEndpoint(request, env, nowMs, ipHash, cors);
  }

  const adminBase = adminBasePath(env);
  if (path.startsWith(`${adminBase}/`)) {
    const action = path.slice(adminBase.length + 1);
    if (ADMIN_ACTIONS.has(action)) {
      if (method !== "POST") return jsonResponse({ ok: false, error: "请使用 POST 请求" }, 405, cors);
      return handleAdminRequest(action, request, env, nowMs, ip, ipHash, cors);
    }
  }

  return jsonResponse({ ok: false, error: "接口不存在" }, 404, cors);
}

export default {
  async fetch(request: Request, env: Env, ctx?: ExecutionContextLike): Promise<Response> {
    try {
      return await handleRequest(request, env, ctx);
    } catch (err) {
      const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
      console.error("[muse-license-server] unhandled:", msg);
      return jsonResponse({ ok: false, error: "internal_error" }, 500);
    }
  },
};
