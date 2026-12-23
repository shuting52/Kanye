// ============================================================================
//  license-server-hardened — comprehensive unit tests (Bun test)
//  运行： cd license-server-hardened && bun test test/worker.test.ts
// ============================================================================
import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import worker, {
  ADMIN_RATE_POLICY,
  BODY_LIMIT_BYTES,
  ERROR_TEXT,
  KEY_ALPHABET,
  KEY_LENGTH,
  KV_PREFIX,
  TIERS,
  USER_RATE_POLICY,
  b64urlDecodeToBytes,
  b64urlEncode,
  bytesToHex,
  cardKvKey,
  constantTimeEqual,
  generateCardKey,
  handleRequest,
  hashKey,
  hashMachine,
  isIpAllowed,
  normalizeKey,
  timingSafeEqualHex,
  timingSafeEqualStr,
  verifyTokenWithPrivateKey,
  verifyTokenWithPublicKey,
  type CardRecord,
  type Env,
  type KVNamespaceLike,
} from "../src/index.ts";
import { generateEd25519Keypair } from "../scripts/gen-ed25519-keypair.mjs";

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

const BASE_TIME = Date.parse("2026-12-22T12:00:00.000Z");
const DEFAULT_IP = "198.51.100.7";
const ADMIN_PW = "Admin-Password-Str0ng!2026";
const PEPPER = "unit-test-pepper-0123456789abcdef";
const M1 = "a".repeat(64);
const M2 = "b".repeat(64);
const enc = new TextEncoder();

const KP = await generateEd25519Keypair();
const KP2 = await generateEd25519Keypair();

class MockKV implements KVNamespaceLike {
  store = new Map<string, { value: string; expiresAt?: number }>();
  putCalls = 0;

  async get(key: string): Promise<string | null> {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (entry.expiresAt && Date.now() > entry.expiresAt) {
      this.store.delete(key);
      return null;
    }
    return entry.value;
  }

  async put(
    key: string,
    value: string,
    options?: { expirationTtl?: number; expiration?: number },
  ): Promise<void> {
    this.putCalls += 1;
    const expiresAt = options?.expirationTtl
      ? Date.now() + options.expirationTtl * 1000
      : options?.expiration
        ? options.expiration * 1000
        : undefined;
    this.store.set(key, { value, expiresAt });
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }

  async list(options?: { prefix?: string; cursor?: string; limit?: number }) {
    const prefix = options?.prefix ?? "";
    const names = [...this.store.keys()].filter((k) => k.startsWith(prefix)).sort();
    const offset = options?.cursor ? Number(options.cursor) : 0;
    const limit = options?.limit ?? 1000;
    const slice = names.slice(offset, offset + limit);
    const next = offset + slice.length;
    const complete = next >= names.length;
    return {
      keys: slice.map((name) => ({ name })),
      list_complete: complete,
      cursor: complete ? undefined : String(next),
    };
  }

  allValues(): string[] {
    return [...this.store.values()].map((e) => e.value);
  }

  allKeys(): string[] {
    return [...this.store.keys()];
  }
}

interface Harness {
  env: Env;
  licenseKv: MockKV;
  rateKv: MockKV;
  now: number;
  advance(ms: number): void;
  post(
    path: string,
    body?: unknown,
    opts?: {
      ip?: string;
      headers?: Record<string, string>;
      rawBody?: string;
      method?: string;
    },
  ): Promise<Response>;
  admin(
    path: string,
    body?: Record<string, unknown>,
    opts?: { ip?: string; password?: string; headers?: Record<string, string>; omitHeader?: boolean },
  ): Promise<Response>;
  json(res: Response): Promise<any>;
}

function makeHarness(
  envOverrides: Partial<Env> = {},
  kp: { privateKeyPkcs8B64: string; publicKeySpkiB64: string } = KP,
): Harness {
  const licenseKv = new MockKV();
  const rateKv = new MockKV();
  const env: Env = {
    LICENSE_KV: licenseKv,
    RATE_LIMIT_KV: rateKv,
    ADMIN_PASSWORD: ADMIN_PW,
    ED25519_PRIVATE_KEY_PKCS8_B64: kp.privateKeyPkcs8B64,
    KEY_HMAC_PEPPER: PEPPER,
    ...envOverrides,
  };
  const h: Harness = {
    env,
    licenseKv,
    rateKv,
    now: BASE_TIME,
    advance(ms: number) {
      h.now += ms;
    },
    async post(path, body = {}, opts = {}) {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "CF-Connecting-IP": opts.ip ?? DEFAULT_IP,
        ...(opts.headers ?? {}),
      };
      const method = opts.method ?? "POST";
      const init: RequestInit = { method, headers };
      if (method !== "GET" && method !== "OPTIONS") {
        init.body = opts.rawBody !== undefined ? opts.rawBody : JSON.stringify(body);
      }
      const request = new Request(`https://license.test${path}`, init);
      return handleRequest(request, env, undefined, () => h.now);
    },
    async admin(path, body = {}, opts = {}) {
      const headers: Record<string, string> = { ...(opts.headers ?? {}) };
      if (!opts.omitHeader) headers["X-Admin-Password"] = opts.password ?? ADMIN_PW;
      return h.post(path, body, { ip: opts.ip ?? DEFAULT_IP, headers });
    },
    async json(res: Response) {
      return JSON.parse(await res.text());
    },
  };
  return h;
}

async function createCard(
  h: Harness,
  tier = "month",
  extra: Record<string, unknown> = {},
  opts: { ip?: string } = {},
): Promise<{ key: string; norm: string; kh: string; response: any }> {
  const res = await h.admin("/admin/create", { tier, count: 1, note: "unit-test", ...extra }, opts);
  expect(res.status).toBe(200);
  const body = await h.json(res);
  expect(body.ok).toBe(true);
  expect(Array.isArray(body.keys)).toBe(true);
  expect(body.keys.length).toBe(1);
  const key: string = body.keys[0];
  const norm = normalizeKey(key);
  const kh = await hashKey(PEPPER, norm);
  return { key, norm, kh, response: body };
}

function expectSecurityHeaders(res: Response): void {
  expect(res.headers.get("content-type")).toContain("application/json");
  const cc = res.headers.get("cache-control") ?? "";
  expect(cc).toContain("no-store");
  expect(cc).toContain("private");
  expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  expect(res.headers.get("referrer-policy")).toBe("no-referrer");
  expect(res.headers.get("x-frame-options")).toBe("DENY");
  expect(res.headers.get("content-security-policy")).toContain("default-src 'none'");
  expect(res.headers.get("strict-transport-security")).toContain("max-age=");
  // CORS 默认必须关闭
  expect(res.headers.get("access-control-allow-origin")).toBeNull();
}

// ---------------------------------------------------------------------------
// 1. Key generation / normalization / hashing helpers
// ---------------------------------------------------------------------------

describe("key generation & crypto helpers", () => {
  test("high-entropy keys: 24 chars, 30-char unambiguous alphabet, no sequential patterns, unique", () => {
    const seen = new Set<string>();
    const idxOf = (ch: string) => KEY_ALPHABET.indexOf(ch);
    for (let i = 0; i < 300; i++) {
      const key = generateCardKey();
      expect(key).toMatch(/^[A-Z2-9]{4}(-[A-Z2-9]{4}){5}$/);
      const norm = normalizeKey(key);
      expect(norm.length).toBe(KEY_LENGTH);
      expect(norm.length).toBeGreaterThanOrEqual(20);
      expect(seen.has(norm)).toBe(false);
      seen.add(norm);
      // 无歧义字符
      expect(norm).not.toMatch(/[0O1ILU]/);
      // 无同字符 4 连
      expect(/(.)\1{3,}/.test(norm)).toBe(false);
      // 无 3 连递增/递减序列
      let run = 1;
      for (let j = 1; j < norm.length; j++) {
        const a = idxOf(norm[j - 1]!);
        const b = idxOf(norm[j]!);
        if (a >= 0 && b >= 0 && Math.abs(a - b) === 1) {
          run += 1;
          expect(run).toBeLessThan(3);
        } else {
          run = 1;
        }
      }
      for (const ch of norm) expect(KEY_ALPHABET.includes(ch)).toBe(true);
    }
    // 熵 ≥ 20 字符 × log2(30) ≈ 98 bit（实际 24 字符 ≈ 117.8 bit）
    const entropyBits = KEY_LENGTH * Math.log2(KEY_ALPHABET.length);
    expect(entropyBits).toBeGreaterThan(100);
    expect(KEY_ALPHABET.length).toBe(30);
  });

  test("normalizeKey trims, uppercases, strips separators (client/admin compatible)", () => {
    expect(normalizeKey("  abcd-efgh-2345 ")).toBe("ABCDEFGH2345");
    expect(normalizeKey("")).toBe("");
    expect(normalizeKey(null)).toBe("");
  });

  test("hashKey is HMAC-SHA256(pepper, normalized) and differs by pepper", async () => {
    const key = "ABCD-EFGH-JKMN-2345-PQRS-TVWX";
    const norm = normalizeKey(key);
    const h1 = await hashKey(PEPPER, norm);
    const h2 = await hashKey(PEPPER, norm);
    expect(h1).toBe(h2);
    expect(h1).toMatch(/^[0-9a-f]{64}$/);
    const withHyphen = await hashKey(PEPPER, key);
    expect(withHyphen).not.toBe(h1); // 必须先 normalize 再哈希
    const otherPepper = await hashKey("another-pepper-0123456789abcdef", norm);
    expect(otherPepper).not.toBe(h1);
    // 手工验证 HMAC-SHA256
    const hmacKey = await crypto.subtle.importKey(
      "raw",
      enc.encode(PEPPER),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const sig = await crypto.subtle.sign("HMAC", hmacKey, enc.encode(`card-key:v1:${norm}`));
    expect(bytesToHex(new Uint8Array(sig))).toBe(h1);
  });

  test("hashMachine is stable domain-separated SHA-256", async () => {
    const a = await hashMachine(M1);
    const b = await hashMachine(` ${M1} `);
    expect(a).toBe(b);
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(a).not.toBe(await hashMachine(M2));
  });

  test("constant-time helpers are correct", async () => {
    expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]))).toBe(true);
    expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false);
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3]))).toBe(false);

    expect(timingSafeEqualHex("abcd", "ABCD")).toBe(true);
    expect(timingSafeEqualHex("abcd", "abce")).toBe(false);
    expect(timingSafeEqualHex("zzzz", "zzzz")).toBe(false); // 非 hex

    expect(await timingSafeEqualStr("secret-A", "secret-A")).toBe(true);
    expect(await timingSafeEqualStr("secret-A", "secret-B")).toBe(false);
    expect(await timingSafeEqualStr("secret", "secret-longer")).toBe(false);
    expect(await timingSafeEqualStr("", ADMIN_PW)).toBe(false);
  });

  test("source uses constant-time compare & has no hardcoded secrets", () => {
    const src = readFileSync(fileURLToPath(new URL("../src/index.ts", import.meta.url)), "utf8");
    expect(src).toContain("timingSafeEqualStr(");
    expect(src).toContain("timingSafeEqualHex(");
    expect(src).toContain("crypto.getRandomValues");
    expect(src).not.toMatch(/ADMIN_PASSWORD\s*===\s*["']/);
    expect(src).not.toMatch(/ADMIN_PASSWORD\s*===/);
    // 不应把请求里的密码/正文直接当密码比较
    expect(src).not.toContain("provided === env.ADMIN_PASSWORD");
  });
});

// ---------------------------------------------------------------------------
// 2. Key hashing at rest — plaintext key NEVER stored in KV
// ---------------------------------------------------------------------------

describe("admin create/list & hashed key storage", () => {
  test("plaintext card key never appears in either KV (records, rate limits, audit)", async () => {
    const h = makeHarness();
    const { key, norm, kh } = await createCard(h, "month");

    // card:<kh 前 16 位> 存在，且内容是完整记录
    const kvKey = cardKvKey(kh.slice(0, 16));
    const rawRec = await h.licenseKv.get(kvKey);
    expect(rawRec).not.toBeNull();
    const rec = JSON.parse(rawRec!) as CardRecord;
    expect(rec.kh).toBe(kh);
    expect(rec.id).toBe(kh.slice(0, 12));
    expect(rec.key_hint).toBe(norm.slice(-4));
    expect(rec.tier).toBe("month");
    expect(rec.tier_label).toBe("铂金·1个月");
    expect(rec.duration_seconds).toBe(30 * 86400);
    expect(rec.permanent).toBe(false);
    expect(rec.activated).toBeNull();
    expect(rec.machine).toBeNull();
    expect(rec.banned).toBe(false);
    expect(rec.disabled).toBe(false);

    // 明文卡密绝不在键名或值里（两个 KV + 审计）
    const allKeys = [...h.licenseKv.allKeys(), ...h.rateKv.allKeys()];
    const allValues = [...h.licenseKv.allValues(), ...h.rateKv.allValues()].join("\n");
    expect(allValues).not.toContain(key);
    expect(allValues).not.toContain(norm);
    expect(allKeys.join("\n")).not.toContain(norm);
    expect(allValues).not.toContain(ADMIN_PW);
    // 没有卡密原文/规范化卡密的键名
    expect(allKeys.some((k) => k.includes(norm))).toBe(false);
    // KV 键只有哈希前缀
    expect(allKeys.filter((k) => k.startsWith(KV_PREFIX.card))).toEqual([kvKey]);

    // 审计日志已写入且脱敏
    const auditRes = await h.admin("/admin/audit", {});
    expect(auditRes.status).toBe(200);
    const audit = await h.json(auditRes);
    expect(audit.ok).toBe(true);
    expect(audit.entries.length).toBeGreaterThanOrEqual(1);
    const createEntry = audit.entries.find((e: any) => e.action === "admin_create");
    expect(createEntry).toBeTruthy();
    expect(createEntry.detail.count).toBe(1);
    expect(createEntry.detail.tier).toBe("month");
    expect(JSON.stringify(audit)).not.toContain(key);
    expect(JSON.stringify(audit)).not.toContain(norm);
    expect(JSON.stringify(audit)).not.toContain(ADMIN_PW);
  });

  test("admin list returns compatible rows without plaintext keys", async () => {
    const h = makeHarness();
    const { key, norm, kh } = await createCard(h, "year", { note: "VIP客户" });
    const res = await h.admin("/admin/list", {});
    expect(res.status).toBe(200);
    const body = await h.json(res);
    expect(body.ok).toBe(true);
    expect(body.rows.length).toBe(1);
    const row = body.rows[0];
    expect(row.id).toBe(kh.slice(0, 12));
    expect(row.key_hint).toBe(norm.slice(-4));
    expect(row.key).toBe(""); // 永远不回传明文
    expect(JSON.stringify(body)).not.toContain(key);
    expect(row.tier).toBe("year");
    expect(row.tier_label).toBe("星耀·1年");
    expect(row.note).toBe("VIP客户");
    expect(row.permanent).toBe(false);
    expect(row.expires).toBeNull();
    expect(row.activated).toBeNull();
    expect(row.remaining_seconds).toBeNull();
    expect(row.duration_seconds).toBe(365 * 86400);
    expect(row.unbind_count).toBe(0);
    expect(row.banned).toBe(false);
    expect(row.disabled).toBe(false);
    expect(row.expired).toBe(false);
    expect(row.bound).toBe(false);
    expect(row.created).toBe(new Date(BASE_TIME).toISOString());
  });

  test("admin create validates tier & count; custom tier needs duration_seconds", async () => {
    const h = makeHarness();
    const badTier = await h.json(await h.admin("/admin/create", { tier: "nope", count: 1 }));
    expect(badTier.ok).toBe(false);
    expect(badTier.error).toBe("不支持的档位");
    const badCount = await h.json(await h.admin("/admin/create", { tier: "month", count: 0 }));
    expect(badCount.ok).toBe(false);
    const customNoDur = await h.json(await h.admin("/admin/create", { tier: "custom", count: 1 }));
    expect(customNoDur.ok).toBe(false);
    const customOk = await h.json(
      await h.admin("/admin/create", { tier: "custom", count: 1, duration_seconds: 3600 }),
    );
    expect(customOk.ok).toBe(true);
    expect(customOk.keys.length).toBe(1);
    const multi = await h.json(await h.admin("/admin/create", { tier: "day", count: 3 }));
    expect(multi.ok).toBe(true);
    expect(multi.keys.length).toBe(3);
    expect(new Set(multi.keys.map((k: string) => normalizeKey(k))).size).toBe(3);
  });

  test("admin endpoints accept body admin_password fallback (no header)", async () => {
    const h = makeHarness();
    const res = await h.post("/admin/list", { admin_password: ADMIN_PW });
    expect(res.status).toBe(200);
    expect((await h.json(res)).ok).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 3. Activate / check / unbind & single-machine binding
// ---------------------------------------------------------------------------

describe("activate / check / unbind lifecycle & single-machine binding", () => {
  test("valid activate binds machine, issues Ed25519 token, check/unbind work, cross-machine rejected", async () => {
    const h = makeHarness();
    const { key, kh } = await createCard(h, "month");

    // --- 首次激活 ---
    const actRes = await h.post("/activate", { key, machine: M1 });
    expect(actRes.status).toBe(200);
    expectSecurityHeaders(actRes);
    const act = await h.json(actRes);
    expect(act.ok).toBe(true);
    expect(act.tier).toBe("month");
    expect(act.tier_label).toBe("铂金·1个月");
    expect(act.duration_seconds).toBe(30 * 86400);
    expect(act.permanent).toBe(false);
    expect(act.remaining_seconds).toBe(30 * 86400);
    expect(act.expires).toBe(new Date(BASE_TIME + 30 * 86400 * 1000).toISOString());
    expect(act.created).toBe(new Date(BASE_TIME).toISOString());
    expect(act.activated).toBe(new Date(BASE_TIME).toISOString());
    expect(act.unbind_count).toBe(0);
    expect(typeof act.token).toBe("string");
    expect(act.token_exp).toBe(Math.floor(BASE_TIME / 1000) + 21600);

    // 令牌可用公钥验签，payload 完整
    const verified = await verifyTokenWithPublicKey(KP.publicKeySpkiB64, act.token, Math.floor(BASE_TIME / 1000));
    expect(verified.valid).toBe(true);
    if (verified.valid) {
      expect(verified.payload).toMatchObject({
        kh: kh.slice(0, 16),
        mh: await hashMachine(M1),
        tier: "month",
        perm: false,
        exp: act.token_exp,
        iat: Math.floor(BASE_TIME / 1000),
      });
      expect(verified.payload.jti).toMatch(/^[0-9a-f]{32}$/);
    }
    // 服务端（仅私钥）验签同样通过
    const verifiedPriv = await verifyTokenWithPrivateKey(
      KP.privateKeyPkcs8B64,
      act.token,
      Math.floor(BASE_TIME / 1000),
    );
    expect(verifiedPriv.valid).toBe(true);

    // --- 同机重复激活：幂等，不叠加也不重置时间 ---
    h.advance(60_000);
    const act2 = await h.json(await h.post("/activate", { key, machine: M1 }));
    expect(act2.ok).toBe(true);
    expect(act2.expires).toBe(act.expires);
    expect(act2.activated).toBe(act.activated);
    expect(act2.remaining_seconds).toBe(30 * 86400 - 60);

    // --- /check 同机成功，签发新令牌 ---
    h.advance(60_000);
    const checkRes = await h.post("/check", { key, machine: M1 });
    expect(checkRes.status).toBe(200);
    const check = await h.json(checkRes);
    expect(check.ok).toBe(true);
    expect(check.expires).toBe(act.expires);
    expect(check.remaining_seconds).toBe(30 * 86400 - 120);
    expect(check.token).not.toBe(act.token);
    expect(check.token_exp).toBe(Math.floor(h.now / 1000) + 21600);

    // --- 跨设备一律拒绝 ---
    const checkOther = await h.json(await h.post("/check", { key, machine: M2 }));
    expect(checkOther.ok).toBe(false);
    expect(checkOther.error).toBe(ERROR_TEXT.boundOther);
    expect(checkOther.bound).toBe(true);

    const actOther = await h.json(await h.post("/activate", { key, machine: M2 }));
    expect(actOther.ok).toBe(false);
    expect(actOther.error).toBe(ERROR_TEXT.boundOther);

    const unbindOther = await h.json(await h.post("/unbind", { key, machine: M2 }));
    expect(unbindOther.ok).toBe(false);
    expect(unbindOther.error).toBe(ERROR_TEXT.boundOther);

    // --- 本机解绑：扣 1 小时，不计 token ---
    const expiresBefore = Date.parse(check.expires);
    h.advance(1000);
    const unbindRes = await h.post("/unbind", { key, machine: M1 });
    const unbind = await unbindRes.json();
    expect(unbind.ok).toBe(true);
    expect(unbind.unbind_count).toBe(1);
    expect(Date.parse(unbind.expires)).toBe(expiresBefore - 3600 * 1000);
    expect(unbind.token).toBeUndefined();
    expect(unbind.permanent).toBe(false);

    // 解绑后本机 check 不再有效，但不会报 bound-other
    const checkAfterUnbind = await h.json(await h.post("/check", { key, machine: M1 }));
    expect(checkAfterUnbind.ok).toBe(false);
    expect(checkAfterUnbind.error).toBe(ERROR_TEXT.notActivated);

    // --- 在另一台设备激活：保留剩余时间（不重置、不延长） ---
    h.advance(5000);
    const actM2 = await h.json(await h.post("/activate", { key, machine: M2 }));
    expect(actM2.ok).toBe(true);
    expect(Date.parse(actM2.expires)).toBe(expiresBefore - 3600 * 1000);
    expect(actM2.activated).toBe(act.activated);
    expect(actM2.unbind_count).toBe(1);

    // 旧设备彻底失效
    const checkM1Again = await h.json(await h.post("/check", { key, machine: M1 }));
    expect(checkM1Again.ok).toBe(false);
    expect(checkM1Again.error).toBe(ERROR_TEXT.boundOther);

    // 新设备 check 成功
    const checkM2 = await h.json(await h.post("/check", { key, machine: M2 }));
    expect(checkM2.ok).toBe(true);
  });

  test("self-unbind: max 10 per UTC month, resets next month, cost never negative-extends", async () => {
    const h = makeHarness();
    const { key } = await createCard(h, "year");
    const M = "c".repeat(64);
    const first = await h.json(await h.post("/activate", { key, machine: M }));
    expect(first.ok).toBe(true);
    const originalExpires = Date.parse(first.expires);

    for (let i = 1; i <= 10; i++) {
      const ub = await h.json(await h.post("/unbind", { key, machine: M }));
      expect(ub.ok).toBe(true);
      expect(ub.unbind_count).toBe(i);
      const re = await h.json(await h.post("/activate", { key, machine: M }));
      expect(re.ok).toBe(true);
    }
    // 10 次解绑共扣 10 小时
    const after10 = await h.json(await h.post("/check", { key, machine: M }));
    expect(Date.parse(after10.expires)).toBe(originalExpires - 10 * 3600 * 1000);

    const blocked = await h.json(await h.post("/unbind", { key, machine: M }));
    expect(blocked.ok).toBe(false);
    expect(blocked.error).toContain("本月解绑次数已用完");
    // 次数未增加
    const still = await h.json(await h.post("/check", { key, machine: M }));
    expect(still.unbind_count).toBe(10);

    // 跨到下一个 UTC 自然月后可再次解绑
    h.now = Date.UTC(2027, 0, 1, 0, 0, 5);
    const nextMonth = await h.json(await h.post("/unbind", { key, machine: M }));
    expect(nextMonth.ok).toBe(true);
    expect(nextMonth.unbind_count).toBe(11);
  });

  test("permanent card: never expires, unbind does not deduct time", async () => {
    const h = makeHarness();
    const { key } = await createCard(h, "forever");
    const act = await h.json(await h.post("/activate", { key, machine: M1 }));
    expect(act.ok).toBe(true);
    expect(act.permanent).toBe(true);
    expect(act.expires).toBeNull();
    expect(act.remaining_seconds).toBeNull();
    expect(act.token_exp).toBe(Math.floor(BASE_TIME / 1000) + 21600); // 永久卡按 TTL 上限签发

    const verified = await verifyTokenWithPublicKey(KP.publicKeySpkiB64, act.token, Math.floor(BASE_TIME / 1000));
    expect(verified.valid).toBe(true);
    if (verified.valid) expect(verified.payload.perm).toBe(true);

    h.advance(1000);
    const ub = await h.json(await h.post("/unbind", { key, machine: M1 }));
    expect(ub.ok).toBe(true);
    expect(ub.expires).toBeNull();
    expect(ub.permanent).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 4. Expiry, ban, disable, delete, admin operations
// ---------------------------------------------------------------------------

describe("expiry / ban / disable / admin card management", () => {
  test("expired card rejected; unactivated card starts countdown at activation; token TTL capped by expiry", async () => {
    const h = makeHarness();
    const { key } = await createCard(h, "trial15");
    const act = await h.json(await h.post("/activate", { key, machine: M1 }));
    expect(act.ok).toBe(true);
    expect(act.duration_seconds).toBe(900);
    expect(act.remaining_seconds).toBe(900);
    // 令牌 TTL 被实际到期时间截断（900s < 6h）
    expect(act.token_exp).toBe(Math.floor(BASE_TIME / 1000) + 900);

    h.advance(400_000);
    const stillValid = await h.json(await h.post("/check", { key, machine: M1 }));
    expect(stillValid.ok).toBe(true);

    h.advance(900_000 - 399_000); // now = t0 + 901s
    const expiredCheck = await h.json(await h.post("/check", { key, machine: M1 }));
    expect(expiredCheck.ok).toBe(false);
    expect(expiredCheck.error).toBe(ERROR_TEXT.expired);
    expect(expiredCheck.expired).toBe(true);

    const expiredActivate = await h.json(await h.post("/activate", { key, machine: M1 }));
    expect(expiredActivate.ok).toBe(false);
    expect(expiredActivate.error).toBe(ERROR_TEXT.expired);

    // 未激活的卡放多久都不会提前过期，激活才开始计时
    const h2 = makeHarness();
    const fresh = await createCard(h2, "trial15");
    h2.advance(10 * 86400 * 1000);
    const lateAct = await h2.json(await h2.post("/activate", { key: fresh.key, machine: M1 }));
    expect(lateAct.ok).toBe(true);
    expect(lateAct.remaining_seconds).toBe(900);
    expect(lateAct.expires).toBe(new Date(h2.now + 900_000).toISOString());
  });

  test("ban / disable / reset_machine / delete via admin (both full key and id)", async () => {
    const h = makeHarness();
    const { key, kh } = await createCard(h, "month");
    const id = kh.slice(0, 12);
    const act = await h.json(await h.post("/activate", { key, machine: M1 }));
    expect(act.ok).toBe(true);

    // 封禁（按完整卡密，兼容桌面后台）
    const ban1 = await h.json(await h.admin("/admin/ban", { key }));
    expect(ban1).toEqual({ ok: true, banned: true });
    const checkBanned = await h.json(await h.post("/check", { key, machine: M1 }));
    expect(checkBanned.ok).toBe(false);
    expect(checkBanned.error).toBe(ERROR_TEXT.banned);
    expect(checkBanned.banned).toBe(true);
    const actBanned = await h.json(await h.post("/activate", { key, machine: M1 }));
    expect(actBanned.ok).toBe(false);
    expect(actBanned.error).toBe(ERROR_TEXT.banned);

    // 解封（按 id，兼容手机后台）
    const ban2 = await h.json(await h.admin("/admin/ban", { id }));
    expect(ban2).toEqual({ ok: true, banned: false });
    const checkUnbanned = await h.json(await h.post("/check", { key, machine: M1 }));
    expect(checkUnbanned.ok).toBe(true);

    // 禁用 / 启用
    const dis1 = await h.json(await h.admin("/admin/disable", { key }));
    expect(dis1).toEqual({ ok: true, disabled: true });
    const checkDisabled = await h.json(await h.post("/check", { key, machine: M1 }));
    expect(checkDisabled.ok).toBe(false);
    expect(checkDisabled.error).toBe(ERROR_TEXT.disabled);
    expect(checkDisabled.disabled).toBe(true);
    const dis2 = await h.json(await h.admin("/admin/disable", { id }));
    expect(dis2).toEqual({ ok: true, disabled: false });
    expect((await h.json(await h.post("/check", { key, machine: M1 }))).ok).toBe(true);

    // 强制解绑：不扣时长、不计次数；换机后剩余时间不变
    const expiresBefore = Date.parse(act.expires);
    h.advance(60_000);
    const reset = await h.json(await h.admin("/admin/reset_machine", { id }));
    expect(reset.ok).toBe(true);
    const checkAfterReset = await h.json(await h.post("/check", { key, machine: M1 }));
    expect(checkAfterReset.ok).toBe(false);
    expect(checkAfterReset.error).toBe(ERROR_TEXT.notActivated);
    const actM2 = await h.json(await h.post("/activate", { key, machine: M2 }));
    expect(actM2.ok).toBe(true);
    expect(Date.parse(actM2.expires)).toBe(expiresBefore);
    expect(actM2.unbind_count).toBe(0);

    // 删除后卡密无效
    const del = await h.json(await h.admin("/admin/delete", { id }));
    expect(del.ok).toBe(true);
    const afterDelete = await h.json(await h.post("/activate", { key, machine: M2 }));
    expect(afterDelete.ok).toBe(false);
    expect(afterDelete.error).toBe(ERROR_TEXT.invalidKey);
    const list = await h.json(await h.admin("/admin/list", {}));
    expect(list.rows.length).toBe(0);
    // 删除卡密后 KV 里不再残留任何记录（仅审计保留）
    expect(h.licenseKv.allKeys().filter((k) => k.startsWith(KV_PREFIX.card))).toEqual([]);
  });

  test("admin extend / reduce semantics (including permanent conversion)", async () => {
    const h = makeHarness();
    const { key } = await createCard(h, "day");
    const act = await h.json(await h.post("/activate", { key, machine: M1 }));
    const e0 = Date.parse(act.expires);
    expect(e0).toBe(BASE_TIME + 86400 * 1000);

    // 续期 1 个月
    const ext = await h.json(await h.admin("/admin/extend", { key, tier: "month" }));
    expect(ext.ok).toBe(true);
    expect(Date.parse(ext.row.expires)).toBe(e0 + 30 * 86400 * 1000);
    const checkAfterExt = await h.json(await h.post("/check", { key, machine: M1 }));
    expect(Date.parse(checkAfterExt.expires)).toBe(e0 + 30 * 86400 * 1000);

    // 续期为永久
    const extForever = await h.json(await h.admin("/admin/extend", { id: (await hashKey(PEPPER, normalizeKey(key))).slice(0, 12), tier: "forever" }));
    expect(extForever.ok).toBe(true);
    expect(extForever.row.permanent).toBe(true);
    expect(extForever.row.expires).toBeNull();
    const checkPerm = await h.json(await h.post("/check", { key, machine: M1 }));
    expect(checkPerm.ok).toBe(true);
    expect(checkPerm.permanent).toBe(true);
    expect(checkPerm.tier).toBe("forever");
    expect(checkPerm.expires).toBeNull();
    expect(checkPerm.remaining_seconds).toBeNull();
    const permToken = await verifyTokenWithPublicKey(KP.publicKeySpkiB64, checkPerm.token, Math.floor(h.now / 1000));
    expect(permToken.valid).toBe(true);
    if (permToken.valid) expect(permToken.payload.perm).toBe(true);

    // 永久卡减时间必须确认
    const noConfirm = await h.json(await h.admin("/admin/reduce", { key, tier: "month" }));
    expect(noConfirm.ok).toBe(false);
    expect(noConfirm.error).toContain("永久卡减时间需要确认");
    // 未确认不改状态
    expect((await h.json(await h.post("/check", { key, machine: M1 }))).permanent).toBe(true);

    // 确认后：按 1 年折算再扣 1 个月 → 335 天有限卡，tier 必须不再是 forever（客户端会把 forever 当永久）
    const reducePerm = await h.json(
      await h.admin("/admin/reduce", { key, tier: "month", confirm_permanent: true }),
    );
    expect(reducePerm.ok).toBe(true);
    expect(reducePerm.row.permanent).toBe(false);
    expect(reducePerm.row.tier).toBe("custom");
    const expectedSec = 365 * 86400 - 30 * 86400;
    expect(Date.parse(reducePerm.row.expires)).toBe(h.now + expectedSec * 1000);
    const checkAfterReduce = await h.json(await h.post("/check", { key, machine: M1 }));
    expect(checkAfterReduce.ok).toBe(true);
    expect(checkAfterReduce.permanent).toBe(false);
    expect(checkAfterReduce.tier).not.toBe("forever");
    expect(Date.parse(checkAfterReduce.expires)).toBe(h.now + expectedSec * 1000);

    // 再次变永久，然后用 forever 减时间 → 立即到期
    await h.admin("/admin/extend", { key, tier: "forever" });
    const kill = await h.json(
      await h.admin("/admin/reduce", { key, tier: "forever", confirm_permanent: true }),
    );
    expect(kill.ok).toBe(true);
    expect(kill.row.permanent).toBe(false);
    expect(Date.parse(kill.row.expires)).toBeLessThanOrEqual(h.now);
    const dead = await h.json(await h.post("/check", { key, machine: M1 }));
    expect(dead.ok).toBe(false);
    expect(dead.error).toBe(ERROR_TEXT.expired);

    // 普通有限卡减时间
    const h2 = makeHarness();
    const c2 = await createCard(h2, "month");
    const a2 = await h2.json(await h2.post("/activate", { key: c2.key, machine: M1 }));
    const e2 = Date.parse(a2.expires);
    const red = await h2.json(await h2.admin("/admin/reduce", { key: c2.key, tier: "day" }));
    expect(red.ok).toBe(true);
    expect(Date.parse(red.row.expires)).toBe(e2 - 86400 * 1000);
    // 减到扣光（tier=forever 对有限卡 = 立即到期）
    const redAll = await h2.json(await h2.admin("/admin/reduce", { key: c2.key, tier: "forever" }));
    expect(redAll.ok).toBe(true);
    expect(Date.parse(redAll.row.expires)).toBeLessThanOrEqual(h2.now);
    const expired2 = await h2.json(await h2.post("/check", { key: c2.key, machine: M1 }));
    expect(expired2.ok).toBe(false);
    expect(expired2.error).toBe(ERROR_TEXT.expired);

    // 未激活卡续期：时长累加，激活时生效
    const h3 = makeHarness();
    const c3 = await createCard(h3, "day");
    const extUnact = await h3.json(await h3.admin("/admin/extend", { key: c3.key, tier: "month" }));
    expect(extUnact.ok).toBe(true);
    expect(extUnact.row.duration_seconds).toBe(31 * 86400);
    const act3 = await h3.json(await h3.post("/activate", { key: c3.key, machine: M1 }));
    expect(act3.ok).toBe(true);
    expect(act3.duration_seconds).toBe(31 * 86400);
    expect(act3.remaining_seconds).toBe(31 * 86400);

    // 已过期卡续期：从当前时间重新起算
    const h4 = makeHarness();
    const c4 = await createCard(h4, "trial15");
    await h4.post("/activate", { key: c4.key, machine: M1 });
    h4.advance(2 * 86400 * 1000);
    const extExpired = await h4.json(await h4.admin("/admin/extend", { key: c4.key, tier: "day" }));
    expect(extExpired.ok).toBe(true);
    expect(Date.parse(extExpired.row.expires)).toBe(h4.now + 86400 * 1000);
    const revived = await h4.json(await h4.post("/check", { key: c4.key, machine: M1 }));
    expect(revived.ok).toBe(true);
  });

  test("admin action on missing card returns 卡密不存在 without leaking", async () => {
    const h = makeHarness();
    const res = await h.json(await h.admin("/admin/ban", { key: "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF" }));
    expect(res.ok).toBe(false);
    expect(res.error).toBe("卡密不存在");
    const noParam = await h.json(await h.admin("/admin/ban", {}));
    expect(noParam.ok).toBe(false);
    expect(noParam.error).toBe("缺少卡密参数");
  });
});

// ---------------------------------------------------------------------------
// 5. Ed25519 token tamper rejection
// ---------------------------------------------------------------------------

describe("Ed25519 token verification & tamper rejection", () => {
  async function tokenFixture() {
    const h = makeHarness();
    const { key } = await createCard(h, "month");
    const act = await h.json(await h.post("/activate", { key, machine: M1 }));
    expect(act.ok).toBe(true);
    return { h, key, token: act.token as string, tokenExp: act.token_exp as number };
  }

  test("flipping 1 byte anywhere (payload / signature / header) fails verification", async () => {
    const { token } = await tokenFixture();
    const nowSec = Math.floor(BASE_TIME / 1000);
    const [hPart, pPart, sPart] = token.split(".") as [string, string, string];

    // 基线：原 token 合法
    expect((await verifyTokenWithPublicKey(KP.publicKeySpkiB64, token, nowSec)).valid).toBe(true);

    // 1) 改 payload 中 1 个字节（month -> monrh），保留原签名
    const payloadBytes = b64urlDecodeToBytes(pPart);
    const payloadText = new TextDecoder().decode(payloadBytes);
    const tamperedText = payloadText.replace('"month"', '"monrh"');
    expect(tamperedText).not.toBe(payloadText);
    const tamperedPayloadPart = b64urlEncode(enc.encode(tamperedText));
    const tamperedToken = `${hPart}.${tamperedPayloadPart}.${sPart}`;
    const r1 = await verifyTokenWithPublicKey(KP.publicKeySpkiB64, tamperedToken, nowSec);
    expect(r1.valid).toBe(false);
    const r1Priv = await verifyTokenWithPrivateKey(KP.privateKeyPkcs8B64, tamperedToken, nowSec);
    expect(r1Priv.valid).toBe(false);
    expect((await h_verifyConfig(tamperedToken, M1)).ok).toBe(false);

    // 2) 翻转签名最后 1 个字节（base64url 字符改 1 位）
    const sigBytes = b64urlDecodeToBytes(sPart);
    const flippedSig = new Uint8Array(sigBytes);
    flippedSig[flippedSig.length - 1] = flippedSig[flippedSig.length - 1]! ^ 0x01;
    const badSigToken = `${hPart}.${pPart}.${b64urlEncode(flippedSig)}`;
    const r2 = await verifyTokenWithPublicKey(KP.publicKeySpkiB64, badSigToken, nowSec);
    expect(r2.valid).toBe(false);
    if (!r2.valid) expect(r2.error).toBe("令牌签名无效");
    expect((await verifyTokenWithPrivateKey(KP.privateKeyPkcs8B64, badSigToken, nowSec)).valid).toBe(false);

    // 3) 翻转签名中间 1 个字节
    const midSig = new Uint8Array(sigBytes);
    midSig[Math.floor(midSig.length / 2)] ^= 0x80;
    const badSigToken2 = `${hPart}.${pPart}.${b64urlEncode(midSig)}`;
    expect((await verifyTokenWithPublicKey(KP.publicKeySpkiB64, badSigToken2, nowSec)).valid).toBe(false);

    // 4) 翻转 payload 的最后 1 个字节（原始字节级翻转，重编码后验签必须失败）
    const flippedPayload = new Uint8Array(payloadBytes);
    flippedPayload[flippedPayload.length - 2] = flippedPayload[flippedPayload.length - 2]! ^ 0x01;
    const flippedPayloadToken = `${hPart}.${b64urlEncode(flippedPayload)}.${sPart}`;
    expect((await verifyTokenWithPublicKey(KP.publicKeySpkiB64, flippedPayloadToken, nowSec)).valid).toBe(false);

    // 5) 改 header（alg/typ 被改 → 格式错误；重签也不行）
    const headerPart = b64urlEncode(enc.encode(JSON.stringify({ alg: "Ed25519", typ: "MLX" })));
    const badHeaderToken = `${headerPart}.${pPart}.${sPart}`;
    expect((await verifyTokenWithPublicKey(KP.publicKeySpkiB64, badHeaderToken, nowSec)).valid).toBe(false);

    // 6) 用另一把密钥签同一个 payload → 在官方公钥下无效
    const decodedPayload = JSON.parse(payloadText);
    const [h2, p2, s2] = (await (async () => {
      const headerPart2 = b64urlEncode(enc.encode(JSON.stringify({ alg: "Ed25519", typ: "MLT" })));
      const payloadPart2 = b64urlEncode(enc.encode(JSON.stringify(decodedPayload)));
      const priv2 = await crypto.subtle.importKey(
        "pkcs8",
        Uint8Array.from(atob(KP2.privateKeyPkcs8B64), (c) => c.charCodeAt(0)),
        { name: "Ed25519" } as unknown as AlgorithmIdentifier,
        false,
        ["sign"],
      );
      const sig2 = new Uint8Array(
        await crypto.subtle.sign(
          { name: "Ed25519" } as unknown as AlgorithmIdentifier,
          priv2,
          enc.encode(`${headerPart2}.${payloadPart2}`),
        ),
      );
      return [headerPart2, payloadPart2, b64urlEncode(sig2)];
    })());
    const otherKeyToken = `${h2}.${p2}.${s2}`;
    expect((await verifyTokenWithPublicKey(KP.publicKeySpkiB64, otherKeyToken, nowSec)).valid).toBe(false);
    // 但它自己那把公钥可以验过（证明签名逻辑正确，不是格式问题）
    expect((await verifyTokenWithPublicKey(KP2.publicKeySpkiB64, otherKeyToken, nowSec)).valid).toBe(true);

    // 7) 截断 / 乱码 token
    expect((await verifyTokenWithPublicKey(KP.publicKeySpkiB64, "abc.def", nowSec)).valid).toBe(false);
    expect((await verifyTokenWithPublicKey(KP.publicKeySpkiB64, "not-a-token", nowSec)).valid).toBe(false);
    expect((await verifyTokenWithPublicKey(KP.publicKeySpkiB64, token.slice(0, -4), nowSec)).valid).toBe(false);
  });

  test("expired token rejected by verifier and by /v1/config", async () => {
    const { token, tokenExp } = await tokenFixture();
    // 到期前 1 秒有效
    expect((await verifyTokenWithPublicKey(KP.publicKeySpkiB64, token, tokenExp - 1)).valid).toBe(true);
    // 到期瞬间及之后失效
    const expired = await verifyTokenWithPublicKey(KP.publicKeySpkiB64, token, tokenExp);
    expect(expired.valid).toBe(false);
    if (!expired.valid) expect(expired.error).toBe("令牌已过期");
    expect((await verifyTokenWithPrivateKey(KP.privateKeyPkcs8B64, token, tokenExp)).valid).toBe(false);
  });

  // helper 用新 env 调 /v1/config（避免消耗 fixture 的限流状态）
  async function h_verifyConfig(token: string, machine: string): Promise<any> {
    const h = makeHarness();
    // 在同一个 KV 里放一个有效卡密太麻烦，这里只验证被篡改的 token 被拒绝（签名校验在 KV 查询之前）
    const res = await h.post("/v1/config", { token, machine });
    return h.json(res);
  }
});

// ---------------------------------------------------------------------------
// 6. Protected /v1/config endpoint
// ---------------------------------------------------------------------------

describe("POST /v1/config (protected server data)", () => {
  async function setup(envOverrides: Partial<Env> = {}) {
    const h = makeHarness(envOverrides);
    const { key, kh } = await createCard(h, "month");
    const act = await h.json(await h.post("/activate", { key, machine: M1 }));
    expect(act.ok).toBe(true);
    return { h, key, kh, token: act.token as string, tokenExp: act.token_exp as number };
  }

  test("valid token + matching machine returns server config; both body token & Bearer work", async () => {
    const { h, token } = await setup();

    const res = await h.post("/v1/config", { token, machine: M1 });
    expect(res.status).toBe(200);
    expectSecurityHeaders(res);
    const body = await h.json(res);
    expect(body.ok).toBe(true);
    expect(body.tier).toBe("month");
    expect(body.tier_label).toBe("铂金·1个月");
    expect(body.permanent).toBe(false);
    expect(typeof body.expires).toBe("string");
    expect(body.token_exp).toBe(Math.floor(BASE_TIME / 1000) + 21600);
    expect(body.config).toBeTruthy();
    expect(Array.isArray(body.config.prompts)).toBe(true);
    expect(Array.isArray(body.config.presets)).toBe(true);
    expect(body.config.vip).toBeTruthy();

    // Authorization: Bearer 方式
    const res2 = await h.post(
      "/v1/config",
      { machine: M1 },
      { headers: { Authorization: `Bearer ${token}` } },
    );
    expect(res2.status).toBe(200);
    expect((await h.json(res2)).ok).toBe(true);

    // 自定义 SERVER_CONFIG_JSON
    const h2 = makeHarness({
      SERVER_CONFIG_JSON: JSON.stringify({ version: "v2", prompts: [{ id: "p1", text: "hello" }] }),
    });
    const c2 = await createCard(h2, "month");
    const a2 = await h2.json(await h2.post("/activate", { key: c2.key, machine: M1 }));
    const res3 = await h2.post("/v1/config", { token: a2.token, machine: M1 });
    const body3 = await h2.json(res3);
    expect(body3.ok).toBe(true);
    expect(body3.config).toEqual({ version: "v2", prompts: [{ id: "p1", text: "hello" }] });
  });

  test("rejects machine mismatch, tampered/expired/missing token, tampered config token", async () => {
    const { h, token } = await setup();

    // 设备不匹配
    const wrongMachine = await h.post("/v1/config", { token, machine: M2 });
    expect(wrongMachine.status).toBe(401);
    const wm = await h.json(wrongMachine);
    expect(wm.ok).toBe(false);
    expect(wm.error).toBe(ERROR_TEXT.boundOther);

    // 篡改 payload
    const [hp, pp, sp] = token.split(".") as [string, string, string];
    const tamperedPayload = b64urlEncode(
      enc.encode(new TextDecoder().decode(b64urlDecodeToBytes(pp)).replace('"perm":false', '"perm":true')),
    );
    const tamperedRes = await h.post("/v1/config", { token: `${hp}.${tamperedPayload}.${sp}`, machine: M1 });
    expect(tamperedRes.status).toBe(401);
    expect((await h.json(tamperedRes)).ok).toBe(false);

    // 缺少 token
    const noToken = await h.post("/v1/config", { machine: M1 });
    expect(noToken.status).toBe(401);
    expect((await h.json(noToken)).error).toBe("缺少令牌");

    // 垃圾 token
    const garbage = await h.post("/v1/config", { token: "x.y.z", machine: M1 });
    expect(garbage.status).toBe(401);

    // 设备码非法
    const badMachine = await h.post("/v1/config", { token, machine: "!!" });
    expect(badMachine.status).toBe(400);

    // 过期：时间推进超过 token_exp
    h.now = BASE_TIME + 21600 * 1000 + 1;
    const expired = await h.post("/v1/config", { token, machine: M1 });
    expect(expired.status).toBe(401);
    expect((await h.json(expired)).error).toBe("令牌已过期");
  });

  test("revocation: ban / disable / delete / rebind / reduce-to-expired invalidate previously issued tokens", async () => {
    // ban
    {
      const { h, key, token } = await setup();
      await h.admin("/admin/ban", { key });
      const res = await h.post("/v1/config", { token, machine: M1 });
      expect(res.status).toBe(403);
      const body = await h.json(res);
      expect(body.error).toBe(ERROR_TEXT.banned);
      expect(body.banned).toBe(true);
    }
    // disable
    {
      const { h, key, token } = await setup();
      await h.admin("/admin/disable", { key });
      const res = await h.post("/v1/config", { token, machine: M1 });
      expect(res.status).toBe(403);
      expect((await h.json(res)).error).toBe(ERROR_TEXT.disabled);
    }
    // delete
    {
      const { h, key, token } = await setup();
      await h.admin("/admin/delete", { key });
      const res = await h.post("/v1/config", { token, machine: M1 });
      expect(res.status).toBe(401);
      expect((await h.json(res)).error).toBe(ERROR_TEXT.invalidKey);
    }
    // rebind (reset_machine then activate on M2)
    {
      const { h, key, token } = await setup();
      await h.admin("/admin/reset_machine", { key });
      const actM2 = await h.json(await h.post("/activate", { key, machine: M2 }));
      expect(actM2.ok).toBe(true);
      const oldDevice = await h.post("/v1/config", { token, machine: M1 });
      expect(oldDevice.status).toBe(401);
      expect((await h.json(oldDevice)).error).toBe(ERROR_TEXT.boundOther);
      // 新设备的新令牌可以访问
      const newDevice = await h.post("/v1/config", { token: actM2.token, machine: M2 });
      expect(newDevice.status).toBe(200);
    }
    // reduce to expired while token still unexpired
    {
      const { h, key, token } = await setup();
      const red = await h.json(await h.admin("/admin/reduce", { key, tier: "forever" }));
      expect(red.ok).toBe(true);
      const res = await h.post("/v1/config", { token, machine: M1 });
      expect(res.status).toBe(401);
      expect((await h.json(res)).error).toBe(ERROR_TEXT.expired);
    }
  });
});

// ---------------------------------------------------------------------------
// 7. Brute-force protection: IP + machine + key dimensions & admin lockout
// ---------------------------------------------------------------------------

describe("brute-force lockouts (429 + Retry-After + audit)", () => {
  test("IP lockout: 5 failures in 10 min -> 15 min lock; valid key blocked from same IP; other IP unaffected; expires", async () => {
    const h = makeHarness();
    // 管理员用独立 IP 建一张有效卡
    const { key: validKey } = await createCard(h, "month", {}, { ip: "203.0.113.99" });

    const attackIp = "192.0.2.10";
    let lastStatus = 0;
    let lastBody: any = null;
    for (let i = 0; i < 5; i++) {
      const res = await h.post(
        "/activate",
        { key: `AAAA-BBBB-CCCC-DDDD-EEEE-${String(i).repeat(4).slice(0, 4)}X`, machine: `machine-${i}` },
        { ip: attackIp },
      );
      lastStatus = res.status;
      lastBody = await h.json(res);
      if (i < 4) {
        expect(res.status).toBe(200);
        expect(lastBody.ok).toBe(false);
        expect(lastBody.error).toBe(ERROR_TEXT.invalidKey);
      }
    }
    // 第 5 次触发锁定 → 429
    expect(lastStatus).toBe(429);
    expect(lastBody.ok).toBe(false);
    expect(lastBody.error).toBe(ERROR_TEXT.rateLimited);
    expect(lastBody.retry_after).toBe(Math.ceil(USER_RATE_POLICY.shortLockMs / 1000));

    // 锁定期间：同 IP 即使带有效卡密也被拒
    const blocked = await h.post("/activate", { key: validKey, machine: M1 }, { ip: attackIp });
    expect(blocked.status).toBe(429);
    const retryAfter = Number(blocked.headers.get("retry-after"));
    expect(retryAfter).toBeGreaterThan(0);
    expect(retryAfter).toBeLessThanOrEqual(900);
    expectSecurityHeaders(blocked);

    // 其他 IP 不受影响
    const otherIp = await h.post("/activate", { key: validKey, machine: M1 }, { ip: "192.0.2.11" });
    expect(otherIp.status).toBe(200);
    expect((await h.json(otherIp)).ok).toBe(true);

    // 锁定事件已写入审计日志，且不包含任何明文卡密/密码
    const audit = await h.json(await h.admin("/admin/audit", { limit: 50 }));
    const lockEntry = audit.entries.find((e: any) => e.action === "user_lockout");
    expect(lockEntry).toBeTruthy();
    expect(lockEntry.detail.endpoint).toBe("/activate");
    expect(lockEntry.detail.lock_seconds).toBe(900);
    const kvDump = [...h.licenseKv.allValues(), ...h.rateKv.allValues()].join("\n");
    expect(kvDump).not.toContain(ADMIN_PW);
    expect(audit.entries.some((e: any) => JSON.stringify(e).includes(validKey))).toBe(false);

    // 15 分钟后自动解锁
    h.advance(USER_RATE_POLICY.shortLockMs + 1000);
    const unlocked = await h.post("/activate", { key: validKey, machine: M1 }, { ip: attackIp });
    expect(unlocked.status).toBe(200);
    expect((await h.json(unlocked)).ok).toBe(true);
  });

  test("machine lockout: 5 failures across different IPs lock that machine hash", async () => {
    const h = makeHarness();
    const { key: validKey } = await createCard(h, "month", {}, { ip: "203.0.113.99" });
    const badMachine = "d".repeat(64);

    let status = 0;
    for (let i = 0; i < 5; i++) {
      const res = await h.post(
        "/check",
        { key: `ZZZZ-YYYY-XXXX-WWWW-VVVV-${String(i)}${i}${i}${i}`, machine: badMachine },
        { ip: `192.0.2.${20 + i}` },
      );
      status = res.status;
    }
    expect(status).toBe(429);

    // 同设备码换新 IP 仍被锁（即使带有效卡密）
    const locked = await h.post("/check", { key: validKey, machine: badMachine }, { ip: "192.0.2.40" });
    expect(locked.status).toBe(429);

    // 不同设备码 + 新 IP 正常
    const otherMachine = await h.post("/activate", { key: validKey, machine: "e".repeat(64) }, { ip: "192.0.2.41" });
    expect(otherMachine.status).toBe(200);

    // 审计记录 scope 含 machine
    const audit = await h.json(await h.admin("/admin/audit", {}));
    const lockEntry = audit.entries.find((e: any) => e.action === "user_lockout");
    expect(lockEntry).toBeTruthy();
    expect(lockEntry.detail.endpoint).toBe("/check");
  });

  test("long lockout: 15 failures within 1 hour -> 24h lock (Retry-After ~86400)", async () => {
    const h = makeHarness();
    const { key: validKey } = await createCard(h, "month", {}, { ip: "203.0.113.99" });
    const attackIp = "192.0.2.77";
    let lastRes: Response | null = null;
    let lastBody: any = null;

    for (let batch = 0; batch < 3; batch++) {
      const machine = `bad-machine-${batch}`;
      for (let i = 0; i < 5; i++) {
        lastRes = await h.post(
          "/activate",
          { key: `BBBB-CCCC-DDDD-EEEE-FFFF-${batch}${i}XX`, machine },
          { ip: attackIp },
        );
        lastBody = await h.json(lastRes);
      }
      if (batch < 2) {
        // 等短锁过期，但仍在 1 小时长窗口内
        h.advance(USER_RATE_POLICY.shortLockMs + 1000);
      }
    }
    expect(lastRes!.status).toBe(429);
    expect(lastBody.retry_after).toBeGreaterThan(20 * 3600);
    expect(lastBody.retry_after).toBeLessThanOrEqual(24 * 3600);

    // 1 小时后仍然锁定
    h.advance(3600 * 1000);
    const stillLocked = await h.post("/activate", { key: validKey, machine: M1 }, { ip: attackIp });
    expect(stillLocked.status).toBe(429);

    // 24 小时后解锁
    h.advance(24 * 3600 * 1000);
    const unlocked = await h.post("/activate", { key: validKey, machine: M1 }, { ip: attackIp });
    expect(unlocked.status).toBe(200);
    expect((await h.json(unlocked)).ok).toBe(true);
  });

  test("bound-other attempts are counted as failures (key/ip/machine) and lock after 5", async () => {
    const h = makeHarness();
    const { key } = await createCard(h, "month", {}, { ip: "203.0.113.99" });
    const act = await h.json(await h.post("/activate", { key, machine: M1 }));
    expect(act.ok).toBe(true);

    const thiefIp = "192.0.2.150";
    let lastStatus = 0;
    let lastBody: any = null;
    for (let i = 0; i < 5; i++) {
      const res = await h.post("/check", { key, machine: `thief-machine-${i}` }, { ip: thiefIp });
      lastStatus = res.status;
      lastBody = await h.json(res);
      if (i < 4) expect(lastBody.error).toBe(ERROR_TEXT.boundOther);
    }
    expect(lastStatus).toBe(429);
    expect(lastBody.error).toBe(ERROR_TEXT.rateLimited);

    // 原机主（不同 IP）仍可使用（machine & key 维度？key 维度也被计了 5 次！
    // 注意：同一个卡密的 key 维度会锁，攻击者用被盗卡密也能锁住原机主 → 这是有意的防爆破取舍，
    // 15 分钟后自动解除；这里验证原机主等 15 分钟后恢复）
    h.advance(USER_RATE_POLICY.shortLockMs + 1000);
    const owner = await h.post("/check", { key, machine: M1 }, { ip: "192.0.2.151" });
    expect(owner.status).toBe(200);
    expect((await h.json(owner)).ok).toBe(true);
  });

  test("/check and /unbind are also brute-force protected", async () => {
    for (const endpoint of ["/check", "/unbind"] as const) {
      const h = makeHarness();
      let status = 0;
      for (let i = 0; i < 5; i++) {
        const res = await h.post(endpoint, { key: `CCCC-DDDD-EEEE-FFFF-2222-${i}AAA`, machine: M1 }, { ip: "192.0.2.200" });
        status = res.status;
      }
      expect(status).toBe(429);
    }
  });

  test("admin lockout: 3 wrong passwords -> 1h IP lock + audit entry; other IP unaffected; unlocks after 1h", async () => {
    const h = makeHarness();
    const adminIp = "192.0.2.66";
    const r1 = await h.admin("/admin/list", {}, { ip: adminIp, password: "wrong-password-1" });
    expect(r1.status).toBe(401);
    const j1 = await h.json(r1);
    expect(j1.ok).toBe(false);
    expect(j1.error).toBe("后台密码错误");

    const r2 = await h.admin("/admin/list", {}, { ip: adminIp, password: "wrong-password-2" });
    expect(r2.status).toBe(401);

    const r3 = await h.admin("/admin/list", {}, { ip: adminIp, password: "wrong-password-3" });
    expect(r3.status).toBe(429);
    expectSecurityHeaders(r3);
    const j3 = await h.json(r3);
    expect(j3.error).toBe(ERROR_TEXT.rateLimited);
    expect(Number(r3.headers.get("retry-after"))).toBe(3600);

    // 锁定后即使密码正确也拒绝
    const r4 = await h.admin("/admin/list", {}, { ip: adminIp, password: ADMIN_PW });
    expect(r4.status).toBe(429);

    // 另一 IP 不受影响
    const rOther = await h.admin("/admin/list", {}, { ip: "192.0.2.67" });
    expect(rOther.status).toBe(200);
    expect((await h.json(rOther)).ok).toBe(true);

    // 审计：admin_lockout + admin_auth_failed，含脱敏、绝不含密码
    const auditRes = await h.admin("/admin/audit", { limit: 50 }, { ip: "192.0.2.67" });
    const audit = await h.json(auditRes);
    expect(audit.ok).toBe(true);
    const lockEntries = audit.entries.filter((e: any) => e.action === "admin_lockout");
    expect(lockEntries.length).toBe(1);
    expect(lockEntries[0].detail.lock_seconds).toBe(3600);
    expect(lockEntries[0].detail.fails).toBe(3);
    expect(audit.entries.filter((e: any) => e.action === "admin_auth_failed").length).toBe(2);
    const dump = JSON.stringify(audit);
    expect(dump).not.toContain("wrong-password-1");
    expect(dump).not.toContain("wrong-password-3");
    expect(dump).not.toContain(ADMIN_PW);
    // 审计确实落在 KV 中
    expect(h.licenseKv.allKeys().some((k) => k.startsWith(KV_PREFIX.audit))).toBe(true);

    // 1 小时后解锁
    h.advance(ADMIN_RATE_POLICY.shortLockMs + 1000);
    const unlocked = await h.admin("/admin/list", {}, { ip: adminIp, password: ADMIN_PW });
    expect(unlocked.status).toBe(200);
    expect((await h.json(unlocked)).ok).toBe(true);
  });

  test("body admin_password wrong attempts also count toward admin lockout", async () => {
    const h = makeHarness();
    const ip = "192.0.2.88";
    for (let i = 0; i < 3; i++) {
      const res = await h.post("/admin/list", { admin_password: `bad-${i}` }, { ip });
      expect([401, 429]).toContain(res.status);
      if (i === 2) expect(res.status).toBe(429);
    }
  });
});

// ---------------------------------------------------------------------------
// 8. Body limit, strict JSON, security headers, method & routing
// ---------------------------------------------------------------------------

describe("request hardening: body size, strict JSON, headers, methods, routing", () => {
  test("body > 4KB rejected with 413 and security headers; no-store on every response", async () => {
    const h = makeHarness();
    const big = JSON.stringify({ key: "A".repeat(BODY_LIMIT_BYTES + 500), machine: M1 });
    const res = await h.post("/activate", undefined, { rawBody: big });
    expect(res.status).toBe(413);
    const body = await h.json(res);
    expect(body.ok).toBe(false);
    expect(body.error).toBe("请求体过大");
    expectSecurityHeaders(res);

    // 恰好在限制内的请求不会被 413 拦截（返回业务错误 卡密无效）
    const small = JSON.stringify({ key: "ABCD-EFGH-JKMN-2345-PQRS-TVWX", machine: M1 });
    expect(small.length).toBeLessThanOrEqual(BODY_LIMIT_BYTES);
    const ok = await h.post("/activate", undefined, { rawBody: small });
    expect(ok.status).toBe(200);
    expectSecurityHeaders(ok);

    // 后台接口同样限制 4KB
    const bigAdmin = await h.admin("/admin/create", { tier: "month", count: 1, note: "x".repeat(5000) });
    expect(bigAdmin.status).toBe(413);
    expectSecurityHeaders(bigAdmin);

    // 404 / 405 / healthz 均带安全头
    const notFound = await h.post("/nope", {});
    expect(notFound.status).toBe(404);
    expect((await h.json(notFound)).error).toBe("接口不存在");
    expectSecurityHeaders(notFound);

    const wrongMethod = await h.post("/activate", undefined, { method: "GET" });
    expect(wrongMethod.status).toBe(405);
    expectSecurityHeaders(wrongMethod);

    const health = await h.post("/healthz", undefined, { method: "GET" });
    expect(health.status).toBe(200);
    expectSecurityHeaders(health);
  });

  test("malformed / non-object JSON and invalid params rejected", async () => {
    const h = makeHarness();
    const badJson = await h.post("/activate", undefined, { rawBody: "{not json" });
    expect(badJson.status).toBe(400);
    expect((await h.json(badJson)).error).toBe("请求格式错误");

    const arrayJson = await h.post("/activate", undefined, { rawBody: "[1,2,3]" });
    expect(arrayJson.status).toBe(400);

    const empty = await h.post("/activate", undefined, { rawBody: "" });
    expect(empty.status).toBe(400);

    const noKey = await h.post("/activate", { machine: M1 });
    expect(noKey.status).toBe(400);
    expect((await h.json(noKey)).error).toBe("请先填写卡密");

    const badMachine = await h.post("/activate", { key: "ABCD-EFGH-JKMN-2345-PQRS-TVWX", machine: "!!bad machine!!" });
    expect(badMachine.status).toBe(400);
    expect((await h.json(badMachine)).error).toBe("设备码无效");

    const badMachine2 = await h.post("/activate", { key: "ABCD-EFGH-JKMN-2345-PQRS-TVWX", machine: "a" });
    expect(badMachine2.status).toBe(400);
  });

  test("CORS disabled by default; OPTIONS preflight has no ACAO; optional allowlist works", async () => {
    const h = makeHarness();
    const opt = await h.post("/activate", undefined, { method: "OPTIONS" });
    expect(opt.status).toBe(204);
    expect(opt.headers.get("access-control-allow-origin")).toBeNull();

    const getWithOrigin = await h.post("/healthz", undefined, {
      method: "GET",
      headers: { Origin: "https://evil.example" },
    });
    expect(getWithOrigin.headers.get("access-control-allow-origin")).toBeNull();

    // 显式配置白名单后才输出 ACAO，且只回显允许的 Origin
    const h2 = makeHarness({ CORS_ORIGINS: "https://app.example" });
    const allowed = await h2.post("/healthz", undefined, {
      method: "GET",
      headers: { Origin: "https://app.example" },
    });
    expect(allowed.headers.get("access-control-allow-origin")).toBe("https://app.example");
    const denied = await h2.post("/healthz", undefined, {
      method: "GET",
      headers: { Origin: "https://evil.example" },
    });
    expect(denied.headers.get("access-control-allow-origin")).toBeNull();
  });

  test("missing secrets fail closed (500 服务端未完成安全配置)", async () => {
    const h1 = makeHarness({ ED25519_PRIVATE_KEY_PKCS8_B64: undefined });
    const r1 = await h1.post("/activate", { key: "ABCD-EFGH-JKMN-2345-PQRS-TVWX", machine: M1 });
    expect(r1.status).toBe(500);
    expect((await h1.json(r1)).error).toBe(ERROR_TEXT.notConfigured);

    const h2 = makeHarness({ KEY_HMAC_PEPPER: undefined });
    const r2 = await h2.post("/activate", { key: "ABCD-EFGH-JKMN-2345-PQRS-TVWX", machine: M1 });
    expect(r2.status).toBe(500);

    const h3 = makeHarness({ KEY_HMAC_PEPPER: "short" });
    const r3 = await h3.post("/activate", { key: "ABCD-EFGH-JKMN-2345-PQRS-TVWX", machine: M1 });
    expect(r3.status).toBe(500);

    const h4 = makeHarness({ ADMIN_PASSWORD: undefined });
    const r4 = await h4.admin("/admin/create", { tier: "month", count: 1 });
    expect(r4.status).toBe(500);
    expect((await h4.json(r4)).error).toBe(ERROR_TEXT.notConfigured);

    const h5 = makeHarness({ ADMIN_PASSWORD: "short" });
    const r5 = await h5.admin("/admin/create", { tier: "month", count: 1 });
    expect(r5.status).toBe(500);
  });
});

// ---------------------------------------------------------------------------
// 9. Optional hardening: ADMIN_IP_ALLOWLIST, ADMIN_PATH_PREFIX, TOKEN_TTL_SECONDS
// ---------------------------------------------------------------------------

describe("optional env hardening", () => {
  test("ADMIN_IP_ALLOWLIST supports exact IP and IPv4 CIDR; denied IP is audited", async () => {
    expect(isIpAllowed("203.0.113.5", "203.0.113.5,10.0.0.0/8")).toBe(true);
    expect(isIpAllowed("10.200.1.9", "203.0.113.5,10.0.0.0/8")).toBe(true);
    expect(isIpAllowed("198.51.100.7", "203.0.113.5,10.0.0.0/8")).toBe(false);
    expect(isIpAllowed("10.0.0.1", "10.0.0.0/33")).toBe(false);
    expect(isIpAllowed("1.2.3.4", "")).toBe(true);
    expect(isIpAllowed("1.2.3.4", "*")).toBe(true);

    const h = makeHarness({ ADMIN_IP_ALLOWLIST: "203.0.113.5,10.0.0.0/8" });
    const denied = await h.admin("/admin/list", {}, { ip: "198.51.100.7" });
    expect(denied.status).toBe(403);
    expect((await h.json(denied)).error).toBe("禁止访问");
    const allowedExact = await h.admin("/admin/create", { tier: "month", count: 1 }, { ip: "203.0.113.5" });
    expect(allowedExact.status).toBe(200);
    expect((await h.json(allowedExact)).ok).toBe(true);
    const allowedCidr = await h.admin("/admin/list", {}, { ip: "10.1.2.3" });
    expect(allowedCidr.status).toBe(200);

    // 白名单拒绝也要进审计
    const audit = await h.json(await h.admin("/admin/audit", {}, { ip: "203.0.113.5" }));
    expect(audit.entries.some((e: any) => e.action === "admin_denied")).toBe(true);
  });

  test("ADMIN_PATH_PREFIX hides default /admin/* and serves under custom prefix", async () => {
    const h = makeHarness({ ADMIN_PATH_PREFIX: "/x9f2-hidden-admin" });
    const hidden = await h.admin("/admin/list", {});
    expect(hidden.status).toBe(404);
    expect((await h.json(hidden)).error).toBe("接口不存在");

    const works = await h.admin("/x9f2-hidden-admin/list", {});
    expect(works.status).toBe(200);
    expect((await h.json(works)).ok).toBe(true);

    const create = await h.admin("/x9f2-hidden-admin/create", { tier: "month", count: 1 });
    expect(create.status).toBe(200);
    expect((await h.json(create)).ok).toBe(true);

    // 前缀不以 / 开头也能自动补全
    const h2 = makeHarness({ ADMIN_PATH_PREFIX: "secret-admin/" });
    const r2 = await h2.admin("/secret-admin/list", {});
    expect(r2.status).toBe(200);
  });

  test("TOKEN_TTL_SECONDS override and clamping; token expires at license expiry", async () => {
    // 自定义 1h
    const h = makeHarness({ TOKEN_TTL_SECONDS: "3600" });
    const { key } = await createCard(h, "month");
    const act = await h.json(await h.post("/activate", { key, machine: M1 }));
    expect(act.token_exp).toBe(Math.floor(BASE_TIME / 1000) + 3600);

    // 上限 24h
    const h2 = makeHarness({ TOKEN_TTL_SECONDS: "999999" });
    const c2 = await createCard(h2, "forever");
    const a2 = await h2.json(await h2.post("/activate", { key: c2.key, machine: M1 }));
    expect(a2.token_exp).toBe(Math.floor(BASE_TIME / 1000) + 24 * 3600);

    // 下限 60s
    const h3 = makeHarness({ TOKEN_TTL_SECONDS: "1" });
    const c3 = await createCard(h3, "forever");
    const a3 = await h3.json(await h3.post("/activate", { key: c3.key, machine: M1 }));
    expect(a3.token_exp).toBe(Math.floor(BASE_TIME / 1000) + 60);

    // 卡密只剩 100 秒到期 → token 只能活 100 秒
    const h4 = makeHarness();
    const c4 = await createCard(h4, "trial15");
    const a4 = await h4.json(await h4.post("/activate", { key: c4.key, machine: M1 }));
    h4.advance(800_000); // 剩 100s
    const chk = await h4.json(await h4.post("/check", { key: c4.key, machine: M1 }));
    expect(chk.ok).toBe(true);
    expect(chk.remaining_seconds).toBe(100);
    expect(chk.token_exp).toBe(Math.floor(h4.now / 1000) + 100);
  });
});

// ---------------------------------------------------------------------------
// 10. Migration import & keygen script CLI
// ---------------------------------------------------------------------------

describe("admin import (legacy cards) & keygen script", () => {
  test("import hashes legacy keys, preserves status, dedupes, stores no plaintext", async () => {
    const h = makeHarness();
    const legacyKey = "OLD0-KEY1-LEGA-CY22-ABCD-EFGH"; // 旧格式可含 0/1
    const importRes = await h.admin("/admin/import", {
      cards: [
        {
          key: legacyKey,
          tier: "month",
          created: "2026-12-01 08:00:00",
          activated: new Date(BASE_TIME - 10 * 86400 * 1000).toISOString(),
          expires: new Date(BASE_TIME + 20 * 86400 * 1000).toISOString(),
          machine: M2,
          unbind_count: 2,
          note: "老客户",
        },
        { key: "BBBB-CCCC-DDDD-EEEE-FFFF-GGGG", tier: "year", permanent: true, note: "永久老卡" },
        { key: "missing-tier-key" },
      ],
    });
    const imported = await h.json(importRes);
    expect(imported.ok).toBe(true);
    expect(imported.imported).toBe(2);
    expect(imported.skipped).toBe(0);
    expect(imported.errors.length).toBe(1);
    expect(imported.errors[0].index).toBe(2);

    // 明文绝不在 KV
    const dump = [...h.licenseKv.allValues(), ...h.rateKv.allValues()].join("\n");
    expect(dump).not.toContain(legacyKey);
    expect(dump).not.toContain(normalizeKey(legacyKey));

    // 原设备 M2 可直接 check
    const checkM2 = await h.json(await h.post("/check", { key: legacyKey, machine: M2 }));
    expect(checkM2.ok).toBe(true);
    expect(checkM2.tier).toBe("month");
    expect(checkM2.unbind_count).toBe(2);
    expect(checkM2.expires).toBe(new Date(BASE_TIME + 20 * 86400 * 1000).toISOString());
    expect(checkM2.remaining_seconds).toBe(20 * 86400);

    // 其他设备被拒
    const checkM1 = await h.json(await h.post("/check", { key: legacyKey, machine: M1 }));
    expect(checkM1.ok).toBe(false);
    expect(checkM1.error).toBe(ERROR_TEXT.boundOther);

    // 重复导入：跳过
    const again = await h.json(
      await h.admin("/admin/import", { cards: [{ key: legacyKey, tier: "month" }] }),
    );
    expect(again.imported).toBe(0);
    expect(again.skipped).toBe(1);

    // 永久老卡可激活
    const permAct = await h.json(await h.post("/activate", { key: "BBBB-CCCC-DDDD-EEEE-FFFF-GGGG", machine: M1 }));
    expect(permAct.ok).toBe(true);
    expect(permAct.permanent).toBe(true);

    // 导入审计存在（首次导入 imported=2，重复导入 skipped=1）
    const audit = await h.json(await h.admin("/admin/audit", {}));
    const importEntries = audit.entries.filter((e: any) => e.action === "admin_import");
    expect(importEntries.length).toBe(2);
    expect(importEntries.some((e: any) => e.detail.imported === 2)).toBe(true);
    expect(importEntries.some((e: any) => e.detail.skipped === 1)).toBe(true);
    expect(JSON.stringify(importEntries)).not.toContain(legacyKey);
  });

  test("scripts/gen-ed25519-keypair.mjs generates valid PKCS#8 / SPKI keys and prints CLI instructions", async () => {
    expect(KP.privateKeyPkcs8Bytes).toBe(48);
    expect(KP.publicKeySpkiBytes).toBe(44);
    expect(KP.privateKeyPkcs8B64.length).toBeGreaterThan(40);
    expect(KP.publicKeySpkiB64.length).toBeGreaterThan(40);

    // 生成的密钥对确实可签可验
    const priv = await crypto.subtle.importKey(
      "pkcs8",
      Uint8Array.from(atob(KP.privateKeyPkcs8B64), (c) => c.charCodeAt(0)),
      { name: "Ed25519" } as unknown as AlgorithmIdentifier,
      false,
      ["sign"],
    );
    const pub = await crypto.subtle.importKey(
      "spki",
      Uint8Array.from(atob(KP.publicKeySpkiB64), (c) => c.charCodeAt(0)),
      { name: "Ed25519" } as unknown as AlgorithmIdentifier,
      false,
      ["verify"],
    );
    const sig = await crypto.subtle.sign(
      { name: "Ed25519" } as unknown as AlgorithmIdentifier,
      priv,
      enc.encode("hello-ed25519"),
    );
    expect(
      await crypto.subtle.verify(
        { name: "Ed25519" } as unknown as AlgorithmIdentifier,
        pub,
        sig,
        enc.encode("hello-ed25519"),
      ),
    ).toBe(true);

    // CLI 输出（人类可读）
    const scriptPath = fileURLToPath(new URL("../scripts/gen-ed25519-keypair.mjs", import.meta.url));
    const cli = spawnSync(process.execPath, [scriptPath], { encoding: "utf8" });
    expect(cli.status).toBe(0);
    expect(cli.stdout).toContain("wrangler secret put ED25519_PRIVATE_KEY_PKCS8_B64");
    expect(cli.stdout).toContain("公钥（SPKI Base64）");
    expect(cli.stdout).toMatch(/[A-Za-z0-9+/]{60,}={0,2}/);

    // CLI JSON 输出
    const cliJson = spawnSync(process.execPath, [scriptPath, "--json"], { encoding: "utf8" });
    expect(cliJson.status).toBe(0);
    const parsed = JSON.parse(cliJson.stdout);
    expect(parsed.privateKeyPkcs8Bytes).toBe(48);
    expect(parsed.publicKeySpkiBytes).toBe(44);
    expect(typeof parsed.privateKeyPkcs8B64).toBe("string");
    expect(typeof parsed.publicKeySpkiB64).toBe("string");
    // 每次运行都是全新密钥
    expect(parsed.privateKeyPkcs8B64).not.toBe(KP.privateKeyPkcs8B64);
  });

  test("worker default export is wired to handleRequest", async () => {
    const h = makeHarness();
    const req = new Request("https://license.test/healthz", { method: "GET" });
    const res = await worker.fetch(req, h.env);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.ok).toBe(true);
    expect(body.service).toBe("license-server-hardened");
  });
});
