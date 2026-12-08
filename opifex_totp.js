#!/usr/bin/env node
const crypto = require("crypto");

function base32Decode(str) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = str.toUpperCase().replace(/=+$/, "").replace(/\s+/g, "");
  let bits = "";
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) throw new Error("Geçersiz Base32 karakteri: " + ch);
    bits += idx.toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

function generateTotp(secret, nowSec = Math.floor(Date.now() / 1000), step = 30, digits = 6) {
  const key = base32Decode(secret);
  const counter = Math.floor(nowSec / step);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter), 0);
  const hmac = crypto.createHmac("sha1", key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits).toString().padStart(digits, "0");
  return { code, remaining: step - (nowSec % step) };
}

const secret = process.argv[2];
if (!secret || secret === "--help") {
  console.log("\x1b[95m  OPİFEX TOTP CLI\x1b[0m — Kullanım: node opifex_totp.js <BASE32_SECRET>");
} else {
  const { code, remaining } = generateTotp(secret);
  console.log(`\x1b[92m  [✓] 2FA Kod: ${code.slice(0, 3)} ${code.slice(3)}  (Kalan: ${remaining}s)\x1b[0m`);
}
