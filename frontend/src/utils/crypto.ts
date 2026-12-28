/**
 * Pure synchronous SHA-256, CRC16-CCITT, and Zero-Width Steganography Watermark utilities
 * Used so the frontend sandbox performs 100% real cryptographic hash chaining & zero-width encoding/decoding.
 */

// Compact synchronous SHA-256 (FIPS 180-4)
export function sha256Sync(message: string): string {
  const utf8 = unescape(encodeURIComponent(message));
  const msgLen = utf8.length;
  const words: number[] = [];
  for (let i = 0; i < msgLen; i++) {
    words[i >> 2] |= (utf8.charCodeAt(i) & 0xff) << (24 - (i % 4) * 8);
  }
  words[msgLen >> 2] |= 0x80 << (24 - (msgLen % 4) * 8);
  const bitLen = msgLen * 8;
  const totalWords = (((msgLen + 8) >> 6) + 1) * 16;
  while (words.length < totalWords) words.push(0);
  words[totalWords - 2] = Math.floor(bitLen / 0x100000000);
  words[totalWords - 1] = bitLen & 0xffffffff;

  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];

  let H0 = 0x6a09e667;
  let H1 = 0xbb67ae85;
  let H2 = 0x3c6ef372;
  let H3 = 0xa54ff53a;
  let H4 = 0x510e527f;
  let H5 = 0x9b05688c;
  let H6 = 0x1f83d9ab;
  let H7 = 0x5be0cd19;

  const rotr = (n: number, x: number) => (x >>> n) | (x << (32 - n));
  const W = new Array<number>(64);

  for (let block = 0; block < totalWords; block += 16) {
    for (let i = 0; i < 16; i++) W[i] = words[block + i] | 0;
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(7, W[i - 15]) ^ rotr(18, W[i - 15]) ^ (W[i - 15] >>> 3);
      const s1 = rotr(17, W[i - 2]) ^ rotr(19, W[i - 2]) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
    }

    let a = H0, b = H1, c = H2, d = H3, e = H4, f = H5, g = H6, h = H7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[i] + W[i]) | 0;
      const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) | 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) | 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) | 0;
    }

    H0 = (H0 + a) | 0;
    H1 = (H1 + b) | 0;
    H2 = (H2 + c) | 0;
    H3 = (H3 + d) | 0;
    H4 = (H4 + e) | 0;
    H5 = (H5 + f) | 0;
    H6 = (H6 + g) | 0;
    H7 = (H7 + h) | 0;
  }

  return [H0, H1, H2, H3, H4, H5, H6, H7]
    .map((v) => (v >>> 0).toString(16).padStart(8, '0'))
    .join('');
}

// CRC16-CCITT for watermark integrity check
export function crc16Hex(input: string): string {
  let crc = 0xffff;
  for (let i = 0; i < input.length; i++) {
    crc ^= input.charCodeAt(i) << 8;
    for (let j = 0; j < 8; j++) {
      crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc.toString(16).toUpperCase().padStart(4, '0');
}

// Zero-Width Steganography Codec (\u200B = 0, \u200C = 1, \u200D = boundary marker)
const ZW_ZERO = '\u200B';
const ZW_ONE = '\u200C';
const ZW_BOUNDARY = '\u200D';

export interface WatermarkPayload {
  appKey: string;
  username: string;
  timestamp: string;
  crc16: string;
  crcValid: boolean;
  bitLength: number;
}

export function embedZeroWidthWatermark(
  carrierText: string,
  appKey: string,
  username: string,
  timestamp?: string
): { watermarkedText: string; crc16: string; timestamp: string; bitLength: number } {
  const ts = timestamp || new Date().toISOString().replace('T', ' ').slice(0, 19);
  const rawBody = `${appKey}|${username}|${ts}`;
  const crc = crc16Hex(rawBody);
  const fullPayload = `${rawBody}|${crc}`;

  const bytes = new TextEncoder().encode(fullPayload);
  let bits = '';
  for (const b of bytes) {
    bits += b.toString(2).padStart(8, '0');
  }

  const encoded =
    ZW_BOUNDARY +
    bits
      .split('')
      .map((bit) => (bit === '1' ? ZW_ONE : ZW_ZERO))
      .join('') +
    ZW_BOUNDARY;

  // Insert cleanly after the first sentence or character so it survives copy-paste
  const insertPos = Math.min(carrierText.length, Math.max(1, Math.floor(carrierText.length / 3)));
  const watermarkedText = carrierText.slice(0, insertPos) + encoded + carrierText.slice(insertPos);

  return {
    watermarkedText,
    crc16: crc,
    timestamp: ts,
    bitLength: bits.length,
  };
}

export function extractZeroWidthWatermark(suspectText: string): WatermarkPayload | null {
  const firstBoundary = suspectText.indexOf(ZW_BOUNDARY);
  const lastBoundary = suspectText.lastIndexOf(ZW_BOUNDARY);
  if (firstBoundary === -1 || lastBoundary <= firstBoundary) {
    return null;
  }

  const segment = suspectText.slice(firstBoundary + 1, lastBoundary);
  let bits = '';
  for (const ch of segment) {
    if (ch === ZW_ZERO) bits += '0';
    else if (ch === ZW_ONE) bits += '1';
  }
  if (bits.length < 32 || bits.length % 8 !== 0) {
    return null;
  }

  const bytes = new Uint8Array(bits.length / 8);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  }

  try {
    const decoded = new TextDecoder().decode(bytes);
    const parts = decoded.split('|');
    if (parts.length !== 4) return null;
    const [appKey, username, timestamp, crc16] = parts;
    const expectedCrc = crc16Hex(`${appKey}|${username}|${timestamp}`);
    return {
      appKey,
      username,
      timestamp,
      crc16,
      crcValid: crc16.toUpperCase() === expectedCrc,
      bitLength: bits.length,
    };
  } catch {
    return null;
  }
}

export function generateRandomKey(prefix = 'asg_live_'): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  let out = prefix;
  for (let i = 0; i < 28; i++) {
    out += chars[Math.floor(Math.random() * chars.length)];
  }
  return out;
}

export function maskSecret(secret: string): string {
  if (secret.length <= 12) return '••••••••••••';
  return `${secret.slice(0, 12)}••••••••${secret.slice(-4)}`;
}

export function formatTimeNow(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(
    d.getMinutes()
  )}:${pad(d.getSeconds())}`;
}
