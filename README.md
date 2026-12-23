# 🛡️ Muse 卡密验证服务 · 防爆破 + Ed25519 加固版（Cloudflare Worker）

可直接部署的 Cloudflare Worker 卡密服务端，**100% 兼容**你现有的 `license.chengshuting.eu.cc` 接口
（`/activate`、`/check`、`/unbind`、`/admin/*`），并在服务端加上：

- **卡密高熵随机**：24 位无歧义字符（`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`），`crypto.getRandomValues` 拒绝采样，无连续/重复模式。
- **KV 只存哈希**：只保存 `HMAC-SHA256(KEY_HMAC_PEPPER, 规范化卡密)`，绝不存明文卡密；卡密哈希与后台密码都用**恒定时间比较**。（为了兼容旧后台列表，记录里另存一个 4 位 `key_hint` 尾码提示，绝不存完整卡密。）
- **三维防爆破**：`IP + 设备码哈希 + 卡密哈希` 同时计数：10 分钟 5 次失败 → 锁 15 分钟；1 小时 15 次失败 → 锁 24 小时（`429` + `Retry-After`）。
- **后台密码防爆破**：15 分钟 3 次失败 → 该 IP 锁 1 小时；锁定事件写审计日志（脱敏）。
- **Ed25519 短期会话令牌**：`/activate`、`/check` 成功时返回 `token` + `token_exp`（默认 6 小时，最长 24 小时，且不超过卡密到期时间）。
- **受保护配置接口** `POST /v1/config`：必须带有效未过期令牌 + 匹配设备码，才能拿到提示词/预设/VIP 配置。
- **单机绑定**：一卡一机；同机重复激活不重复计时；自助解绑扣 1 小时、每月最多 10 次；解绑/换机不重置到期时间。
- **安全响应头**：`Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、CSP、HSTS；默认关闭 CORS；请求体 ≤ 4 KB。
- **可选加固**：`ADMIN_IP_ALLOWLIST`、自定义 `ADMIN_PATH_PREFIX`、`/admin/audit` 审计查询、`/admin/import` 旧卡迁移。

> 本代码包**没有硬编码任何真实密钥**，也没有部署到 Cloudflare、没有动线上数据，全部由你按下面步骤在自己的 Cloudflare 账号里完成。

---

## 📁 文件清单

```
license-server-hardened/
├── wrangler.toml               # KV 绑定 + 可选配置模板（不含任何密钥）
├── src/index.ts                # 加固版 Worker 全部逻辑
├── scripts/gen-ed25519-keypair.mjs  # 离线生成 Ed25519 密钥对
├── test/worker.test.ts         # 39 个 Bun 单元测试（全部通过）
├── package.json / tsconfig.json / .gitignore
└── README.md                   # 本文件
```

---

## 🚀 部署步骤（约 10 分钟）

### 0. 前置

```bash
cd license-server-hardened
npm install -g wrangler        # 或 npx wrangler
wrangler login                 # 浏览器登录你的 Cloudflare 账号
```

### 1. 创建两个 KV 命名空间

```bash
wrangler kv namespace create LICENSE_KV
wrangler kv namespace create RATE_LIMIT_KV
```

把输出里的 `id` 分别填进 `wrangler.toml` 的 `[[kv_namespaces]]` 两处占位符：
`<REPLACE_WITH_LICENSE_KV_NAMESPACE_ID>`、`<REPLACE_WITH_RATE_LIMIT_KV_NAMESPACE_ID>`。

### 2. 生成全新的 Ed25519 密钥对

```bash
node scripts/gen-ed25519-keypair.mjs
# 或：bun scripts/gen-ed25519-keypair.mjs
```

记下两串输出：

| 输出 | 用途 |
|---|---|
| ① 私钥 `PKCS#8 Base64` | 只放进 Cloudflare Secret `ED25519_PRIVATE_KEY_PKCS8_B64` |
| ② 公钥 `SPKI Base64` | **发回给主助手**，写进 Android 客户端 `v0.11.2` 用于本地验签 |

⚠️ 私钥只在本机终端显示，不要发到聊天、Issue、Git。丢了就换一对并重新发客户端。

### 3. 设置三个 Cloudflare Secret

```bash
# ① 后台密码（建议 ≥ 20 位随机；之后可随时轮换）
wrangler secret put ADMIN_PASSWORD

# ② Ed25519 私钥（粘贴第 2 步生成的 PKCS#8 Base64 私钥）
wrangler secret put ED25519_PRIVATE_KEY_PKCS8_B64

# ③ 卡密哈希胡椒（≥ 16 字符，建议 32 字节随机：openssl rand -base64 32）
wrangler secret put KEY_HMAC_PEPPER
```

> **重要**：`KEY_HMAC_PEPPER` 一旦用来发过卡，就**不要更改**——所有已发卡密在 KV 里都是用它算的 HMAC，换胡椒会让老卡全部对不上。`ADMIN_PASSWORD` 可随时轮换（重新 `wrangler secret put ADMIN_PASSWORD` 并 `wrangler deploy` 后，旧密码立刻失效）。

### 4. 部署并绑定域名

```bash
wrangler deploy
```

然后在 Cloudflare 控制台 → **Workers & Pages → muse-license-server → Settings → Domains & Routes → Add → Custom Domain**，
绑定 `license.chengshuting.eu.cc`（或修改 `wrangler.toml` 里注释掉的 `routes` 后重新 deploy）。

### 5. 部署后自检

```bash
curl https://license.chengshuting.eu.cc/healthz
# -> {"ok":true,"service":"license-server-hardened",...}

# 用后台密码生成一张测试卡
curl -s https://license.chengshuting.eu.cc/admin/create \
  -H "Content-Type: application/json" \
  -H "X-Admin-Password: 你的后台密码" \
  -d '{"tier":"trial15","count":1,"note":"deploy-test"}'
# -> {"ok":true,"keys":["XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"]}
```

---

## 🧱 Cloudflare WAF 限速规则（强烈建议再加一层）

Worker 内部已经有 IP/设备/卡密三维限流；再在 Cloudflare 控制台加边缘限速，挡住还没进 Worker 的洪水：

**Security → WAF → Rate limiting rules → Create rule**

1. **用户接口规则**
   - 匹配：`http.request.uri.path in {"/activate" "/check" "/unbind"}` 且 `http.request.method eq "POST"`
   - 统计特征：**IP**
   - 阈值：每 60 秒 30 次请求（或按你正常用户量调整）
   - 动作：Block，持续 60 秒（或 Managed Challenge）
2. **后台接口规则**
   - 匹配：`http.request.uri.path contains "/admin"`（若改了 `ADMIN_PATH_PREFIX`，换成你的自定义前缀）
   - 统计特征：**IP**
   - 阈值：每 10 分钟 10 次请求
   - 动作：Block，持续 1 小时
3. 顺手开启：**SSL/TLS → Edge Certificates → HSTS**、**Security → Bots → Bot Fight Mode**。

**Turnstile 说明**：Turnstile 是浏览器网页验证码，原生 Android App 的 HTTP 客户端无法直接产 token；不要把它硬塞进 `/activate` 导致 App 全挂。如果以后有「网页版卡密后台/网页购买页」，在那几个页面接 Turnstile 即可；App API 侧用 Worker 限流 + WAF 限速 + 令牌签名更合适。

---

## 📦 旧卡密迁移（重要！上线前必看）

新 Worker 的 KV 是空的。如果你直接把域名切过来，**旧腾讯云 SCF 上的卡密会全部提示「卡密无效」**。
处理方式二选一：

- **方案 1（推荐，不停服）**：保留旧 SCF 域名作为备用服务器，新卡从新 Worker 发；老卡继续走旧服直到过期。
- **方案 2（迁移老卡）**：从旧服务器后台导出卡密清单（明文 key、档位、到期时间、绑定机器、封禁状态），调用迁移接口导入（每批 ≤ 200 张，可重复执行，已存在会跳过）：

```bash
curl -s https://license.chengshuting.eu.cc/admin/import \
  -H "Content-Type: application/json" \
  -H "X-Admin-Password: 你的后台密码" \
  -d '{
    "cards": [
      {
        "key": "旧卡密原文",
        "tier": "month",
        "created": "2026-12-01 08:00:00",
        "activated": "2026-12-02T08:00:00.000Z",
        "expires": "2027-01-01T08:00:00.000Z",
        "machine": "旧机器码原文或64位哈希",
        "unbind_count": 1,
        "banned": false,
        "disabled": false,
        "note": "老客户"
      }
    ]
  }'
# -> {"ok":true,"imported":1,"skipped":0,"errors":[]}
```

导入接口收到明文 key 后**立刻哈希再写 KV**，KV 里仍然只有 HMAC 哈希；审计日志只记哈希 id，不记卡密。

---

## 🔑 后台密码轮换

```bash
wrangler secret put ADMIN_PASSWORD     # 输入新密码
wrangler deploy                        # 让新 Secret 生效
```

- 后台全部操作（`/admin/*`）仍用原来的 `X-Admin-Password` 请求头或 `admin_password` 字段，现有桌面后台 / 手机后台无需改代码。
- 建议给后台再开 `ADMIN_IP_ALLOWLIST`（只允许你的固定 IP / 段）和 `ADMIN_PATH_PREFIX`（把 `/admin` 藏起来）：

```toml
[vars]
ADMIN_PATH_PREFIX = "/x9f2-admin-你的随机后缀"
ADMIN_IP_ALLOWLIST = "你的公网IP,10.0.0.0/8"
```

设置后默认 `/admin/*` 全部返回 404，`/admin/create` 等要改成 `/x9f2-admin-你的随机后缀/create`。
后台可以随时改回注释掉后重新 deploy。

---

## 🔏 API 兼容 & 新增字段

### 用户接口（与旧客户端 100% 兼容）

`POST /activate`、`POST /check`、`POST /unbind`，body：`{"key":"<卡密>","machine":"<设备码>"}`

成功（HTTP 200）：

```json
{
  "ok": true,
  "tier": "month",
  "tier_label": "铂金·1个月",
  "duration_seconds": 2592000,
  "permanent": false,
  "remaining_seconds": 2592000,
  "expires": "2027-01-21T12:00:00.000Z",
  "created": "2026-12-22T12:00:00.000Z",
  "activated": "2026-12-22T12:00:00.000Z",
  "unbind_count": 0,
  "token": "<base64url(header)>.<base64url(payload)>.<base64url(signature)>",
  "token_exp": 1797984000
}
```

- `token` / `token_exp` 是**新增字段**，旧客户端会忽略；`v0.11.2` 用来做本地验签与 `/v1/config` 鉴权。
- `/unbind` 成功不返回 token（已解绑，机器不再持有有效绑定）。
- 失败（HTTP 200）：`{"ok":false,"error":"卡密无效"}` 等：
  `卡密无效` / `卡密已过期` / `卡密已被封禁` / `卡密已被禁用` / `已在其他设备绑定，本机已失效` / `卡密未激活，请先激活`
- 限流（HTTP 429 + `Retry-After` 秒数）：`{"ok":false,"error":"请求过于频繁，请稍后再试","retry_after":900}`

### 后台接口（与 `kami-admin-build` 桌面/手机后台兼容）

`POST /admin/*`，认证：`X-Admin-Password` 头或 body `admin_password`：

| 接口 | 请求 body | 说明 |
|---|---|---|
| `/admin/create` | `{tier, count, note?}` | 生成 1–500 张；返回 `{ok, keys}`（明文卡密**只在此响应里出现一次**） |
| `/admin/list` | `{}` | 返回 `{ok, rows}`，`key` 为空（服务端不存明文），有 `id/key_hint/tier/tier_label/note/permanent/expires/created/activated/remaining_seconds/duration_seconds/unbind_count/banned/disabled/expired/bound` |
| `/admin/extend` | `{key?|id?, tier}` | 续期；`tier="forever"` 转永久 |
| `/admin/reduce` | `{key?|id?, tier, confirm_permanent?}` | 减时间；永久卡必须 `confirm_permanent:true`（按 365 天折算转为有限卡；`tier="forever"` 立即扣光） |
| `/admin/ban` | `{key?|id?}` | 封禁/解封切换 |
| `/admin/disable` | `{key?|id?}` | 禁用/启用切换 |
| `/admin/reset_machine` | `{key?|id?}` | 强制解绑（不扣时长、不计次数） |
| `/admin/delete` | `{key?|id?}` | 删除卡密（立即失效，不可恢复） |
| `/admin/audit` | `{limit?}` | 最近审计日志（新→旧，默认 100，最多 500） |
| `/admin/import` | `{cards:[...], overwrite?}` | 旧卡迁移（单次 ≤ 200 张） |

### 受保护配置接口（新增）

`POST /v1/config`，body `{"token":"<令牌>","machine":"<设备码>"}`（也支持 `Authorization: Bearer <token>`）：

- 校验：Ed25519 签名 → 未过期 → 令牌 `mh` 与设备码匹配 → 回查 KV（未被删除/封禁/禁用/到期/改绑）。
- 成功返回：`{ok:true, tier, tier_label, permanent, expires, token_exp, config:{...}}`。
- `config` 默认是示例提示词/预设；正式内容用 `wrangler.toml` 的 `SERVER_CONFIG_JSON`（或 Secret）下发，改配置不用重新发 APK。

### Ed25519 令牌格式（给 `v0.11.2` 客户端用）

`token = base64url(header) . base64url(payload) . base64url(sig)`，header 固定 `{"alg":"Ed25519","typ":"MLT"}`，payload：

```json
{ "kh": "卡密哈希前16位hex", "mh": "设备码哈希64位hex", "tier": "month", "perm": false, "exp": 1797984000, "iat": 1797962400, "jti": "32位hex" }
```

- 签名输入就是 `header.payload`（base64url 字符串本身，UTF-8 字节），执行 RFC 8032 Ed25519。
- `kh` 同时是服务端 KV 的卡密索引前缀（`card:<kh>`），所以删除/封禁/改绑后旧令牌在 `/v1/config` 会立刻被拒。
- 客户端验签所需公钥：**把 `gen-ed25519-keypair.mjs` 输出的第 ② 串（SPKI Base64）发回给主助手**。

Web/JS 验签参考（Android WebView 或桌面端可直接用）：

```ts
const PUB = "<你的 SPKI Base64 公钥>";
const b64uToBytes = (s: string) => {
  const pad = s.length % 4 ? "=".repeat(4 - (s.length % 4)) : "";
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
const pubKey = await crypto.subtle.importKey(
  "spki", b64uToBytes(PUB), { name: "Ed25519" }, false, ["verify"],
);
const [h, p, s] = token.split(".");
const ok = await crypto.subtle.verify(
  "Ed25519", pubKey, b64uToBytes(s), new TextEncoder().encode(`${h}.${p}`),
);
const payload = JSON.parse(new TextDecoder().decode(b64uToBytes(p)));
if (!ok || payload.exp * 1000 <= Date.now()) throw new Error("令牌无效或已过期");
```

> 原生 Android（Kotlin）：API 33+ 可用 `Signature.getInstance("Ed25519")` + `X509EncodedKeySpec`（SPKI DER）；低版本用 WebView `crypto.subtle` 或 BouncyCastle。`v0.11.2` 里会按这个格式实现。

---

## ✅ 本地测试

```bash
cd license-server-hardened
bun test test/worker.test.ts
```

当前结果：**39 pass / 0 fail**（约 1 万个断言，连续多次运行稳定通过），覆盖：

- 高熵卡密生成（24 位 / 30 字符无歧义字母表 / 无连续模式 / 300 张不重复）
- 卡密哈希存储：两个 KV 的键名与值里都没有明文卡密与后台密码
- 激活 → 单机绑定 → 重复激活幂等 → `/check` → 解绑扣时 → 换机保留剩余时间
- 跨设备拒绝、过期拒绝、封禁/禁用/删除、后台续期/减时间（含永久卡折算确认）
- Ed25519 验签 + 任意位置翻转 1 字节（payload/签名/header）全部失败
- IP 锁、设备码锁、15 次/小时 → 24 小时长锁、`Retry-After`、自动解锁
- 后台 3 次错密码 → 锁 1 小时 + 审计日志；恒定时间比较
- `/v1/config`：有效令牌通过；改机/篡改/过期/封禁/删除/改绑后旧令牌全部失效
- 请求体超过 4 KB → 413；`Cache-Control: no-store` 等安全头；默认无 CORS；缺密钥 fail-closed
- `ADMIN_IP_ALLOWLIST`（单 IP / CIDR）、`ADMIN_PATH_PREFIX` 隐藏 `/admin`、`TOKEN_TTL_SECONDS` 夹紧
- 旧卡导入（只存哈希、可去重）、密钥对生成脚本 CLI

---

## ⚠️ 已知限制（如实说明）

1. **Cloudflare KV 是最终一致性存储**：Worker 用 `lock:card:<kh>`（60 秒 TTL 写锁）做了尽力而为的并发保护，单区域几乎不会冲突；如果你预期同时有几百台设备高频 `/check`，建议把卡密状态迁移到 **Durable Objects / D1** 做强一致事务（接口层不用变）。
2. **Workers 免费计划限制**：每次请求最多 50 个子请求、每天 1000 次 KV 写入——`/admin/create` 每张卡 1 次 KV 写入，免费计划建议每批 ≤ 40 张；卡密上千后请用 Workers Paid（$5/月）或分批。`/admin/list` 每张卡 1 次 KV 读取，也请留意。
3. **`KEY_HMAC_PEPPER` 不可轮换**：换胡椒 = 所有已发卡密哈希失效，只能重新发卡/重新导入。
4. **旧备用域名**：客户端里还内置着 `1550807331-be0wfgadnb.ap-guangzhou.tencentscf.com`；新 Worker 上线后，要么继续保留旧备用服（用于老卡），要么在 `v0.11.2` 里替换成新的备用域名。
5. **Turnstile 不适用于原生 App API**（见上文说明），App 侧防刷靠 Worker 限流 + WAF 限速 + 令牌签名 + 客户端 R8/防重签（`v0.11.2`）。
