#!/usr/bin/env node
/**
 * 离线生成一把全新的 Ed25519 密钥对（用于卡密服务端签发会话令牌）。
 *
 * 用法：
 *   node scripts/gen-ed25519-keypair.mjs          # 人类可读输出
 *   node scripts/gen-ed25519-keypair.mjs --json   # 机器可读 JSON
 *   bun  scripts/gen-ed25519-keypair.mjs
 *
 * 输出：
 *   ① 私钥 PKCS#8 Base64  -> Cloudflare Secret: ED25519_PRIVATE_KEY_PKCS8_B64（只放服务端）
 *   ② 公钥 SPKI Base64    -> 内置进 Android 客户端 v0.11.2 用来验签
 *
 * 安全提示：私钥只在本机终端显示一次，不要粘到聊天、Issue、Git 仓库里。
 */
import path from "node:path";
import { fileURLToPath } from "node:url";

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

/**
 * 生成 Ed25519 密钥对。
 * @returns {Promise<{ privateKeyPkcs8B64: string, publicKeySpkiB64: string, privateKeyPkcs8Bytes: number, publicKeySpkiBytes: number }>}
 */
export async function generateEd25519Keypair() {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  return {
    privateKeyPkcs8B64: bytesToB64(pkcs8),
    publicKeySpkiB64: bytesToB64(spki),
    privateKeyPkcs8Bytes: pkcs8.length,
    publicKeySpkiBytes: spki.length,
  };
}

const isMain =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const jsonMode = process.argv.includes("--json");
  const kp = await generateEd25519Keypair();
  if (jsonMode) {
    console.log(JSON.stringify(kp, null, 2));
  } else {
    console.log("");
    console.log("🔐 已生成全新的 Ed25519 密钥对（私钥请勿泄露 / 勿提交 Git）");
    console.log("");
    console.log("① 私钥（PKCS#8 Base64）—— 只放 Cloudflare Secret：");
    console.log("   执行命令： wrangler secret put ED25519_PRIVATE_KEY_PKCS8_B64");
    console.log("   粘贴这一串：");
    console.log(`   ${kp.privateKeyPkcs8B64}`);
    console.log("");
    console.log("② 公钥（SPKI Base64）—— 内置进 Android 客户端 v0.11.2 用于本地验签：");
    console.log(`   ${kp.publicKeySpkiB64}`);
    console.log("");
    console.log("③ 顺便把公钥发给主助手，写进 v0.11.2 的客户端代码。");
    console.log(`   （私钥 ${kp.privateKeyPkcs8Bytes} 字节 / 公钥 ${kp.publicKeySpkiBytes} 字节，均为标准 DER 格式）`);
    console.log("");
  }
}
