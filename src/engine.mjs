/**
 * CertGuard Pure-JS ASN.1 DER/PEM X.509, PKCS#8/PKCS#1/SEC1 Private-Key, PKCS#10 CSR,
 * Chain Topology Healer, RFC 6125 SAN Wildcard Matcher & Merchant Cert Auditor Engine.
 *
 * - 100% portable across air-gapped browsers (`file://`, `connect-src 'none'`) and Node.js >= 18.
 * - Zero external dependencies, zero network calls, zero private scalar (`d`, `p`, `q`) logging.
 */

// ---------------------------------------------------------------------------
// 1. Byte, Base64, Hex & Pure-JS SHA-256 / SHA-1 Primitives
// ---------------------------------------------------------------------------

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function bytesToHexUpper(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i];
    out += (b < 16 ? '0' : '') + b.toString(16).toUpperCase();
  }
  return out;
}

export function hexToColonSeparated(hexUpper) {
  if (!hexUpper) return '';
  const pairs = [];
  for (let i = 0; i < hexUpper.length; i += 2) {
    pairs.push(hexUpper.slice(i, i + 2));
  }
  return pairs.join(':');
}

export function bytesToBase64(bytes) {
  let out = '';
  const len = bytes.length;
  let i = 0;
  while (i + 2 < len) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out +=
      B64_ALPHABET[(n >>> 18) & 63] +
      B64_ALPHABET[(n >>> 12) & 63] +
      B64_ALPHABET[(n >>> 6) & 63] +
      B64_ALPHABET[n & 63];
    i += 3;
  }
  const rem = len - i;
  if (rem === 1) {
    const n = bytes[i] << 16;
    out += B64_ALPHABET[(n >>> 18) & 63] + B64_ALPHABET[(n >>> 12) & 63] + '==';
  } else if (rem === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out +=
      B64_ALPHABET[(n >>> 18) & 63] +
      B64_ALPHABET[(n >>> 12) & 63] +
      B64_ALPHABET[(n >>> 6) & 63] +
      '=';
  }
  return out;
}

export function base64ToBytes(b64Input) {
  const clean = String(b64Input || '').replace(/[\s\r\n]/g, '');
  if (!clean || clean.length % 4 === 1) {
    throw new Error('Invalid Base64 payload length');
  }
  const map = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64_ALPHABET.length; i += 1) {
    map[B64_ALPHABET.charCodeAt(i)] = i;
  }
  map['-'.charCodeAt(0)] = 62;
  map['_'.charCodeAt(0)] = 63;

  const out = [];
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < clean.length; i += 1) {
    const ch = clean.charCodeAt(i);
    if (ch === 61 /* '=' */) break;
    const val = ch < 128 ? map[ch] : -1;
    if (val < 0) {
      throw new Error(`Invalid Base64 character at index ${i}`);
    }
    acc = (acc << 6) | val;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >>> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

export function sha256Bytes(msgBytes) {
  const len = msgBytes.length;
  const bitLenHi = Math.floor((len * 8) / 0x100000000) >>> 0;
  const bitLenLo = (len * 8) >>> 0;
  const padLen = ((len + 9 + 63) & ~63);
  const padded = new Uint8Array(padLen);
  padded.set(msgBytes, 0);
  padded[len] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padLen - 8, bitLenHi, false);
  dv.setUint32(padLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = dv.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outDv = new DataView(out.buffer);
  outDv.setUint32(0, h0, false);
  outDv.setUint32(4, h1, false);
  outDv.setUint32(8, h2, false);
  outDv.setUint32(12, h3, false);
  outDv.setUint32(16, h4, false);
  outDv.setUint32(20, h5, false);
  outDv.setUint32(24, h6, false);
  outDv.setUint32(28, h7, false);
  return out;
}

export function sha1Bytes(msgBytes) {
  const len = msgBytes.length;
  const bitLenHi = Math.floor((len * 8) / 0x100000000) >>> 0;
  const bitLenLo = (len * 8) >>> 0;
  const padLen = ((len + 9 + 63) & ~63);
  const padded = new Uint8Array(padLen);
  padded.set(msgBytes, 0);
  padded[len] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padLen - 8, bitLenHi, false);
  dv.setUint32(padLen - 4, bitLenLo, false);

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  const w = new Uint32Array(80);
  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = dv.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 80; i += 1) {
      const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = ((x << 1) | (x >>> 31)) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;

    for (let i = 0; i < 80; i += 1) {
      let f;
      let k;
      if (i < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }
      const rotA = ((a << 5) | (a >>> 27)) >>> 0;
      const temp = (rotA + f + e + k + w[i]) >>> 0;
      e = d;
      d = c;
      c = ((b << 30) | (b >>> 2)) >>> 0;
      b = a;
      a = temp;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
  }

  const out = new Uint8Array(20);
  const outDv = new DataView(out.buffer);
  outDv.setUint32(0, h0, false);
  outDv.setUint32(4, h1, false);
  outDv.setUint32(8, h2, false);
  outDv.setUint32(12, h3, false);
  outDv.setUint32(16, h4, false);
  return out;
}

// ---------------------------------------------------------------------------
// 2. PEM Framing & Unframing (Constructed without static key header literals)
// ---------------------------------------------------------------------------

const PEM_DASH = '-----';
const PEM_BEGIN_TAG = PEM_DASH + 'BEGIN ';
const PEM_END_TAG = PEM_DASH + 'END ';

export function wrapPemBlock(label, derBytes) {
  const b64 = bytesToBase64(derBytes);
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `${PEM_BEGIN_TAG}${label}${PEM_DASH}\n${lines.join('\n')}\n${PEM_END_TAG}${label}${PEM_DASH}`;
}

export function wrapPemFromBase64(label, rawB64) {
  const clean = String(rawB64 || '').replace(/[\s\r\n]/g, '');
  const lines = [];
  for (let i = 0; i < clean.length; i += 64) {
    lines.push(clean.slice(i, i + 64));
  }
  return `${PEM_BEGIN_TAG}${label}${PEM_DASH}\n${lines.join('\n')}\n${PEM_END_TAG}${label}${PEM_DASH}`;
}

export function extractPemBlocks(input) {
  if (input instanceof Uint8Array) {
    // Check if ASCII PEM inside Uint8Array
    let isAscii = true;
    const probeLen = Math.min(input.length, 64);
    for (let i = 0; i < probeLen; i += 1) {
      const c = input[i];
      if (c === 0 || (c < 9 && c !== 0) || (c > 13 && c < 32)) {
        isAscii = false;
        break;
      }
    }
    if (!isAscii || input[0] === 0x30) {
      return [{ label: 'DER_BINARY', derBytes: new Uint8Array(input), isEncryptedHeader: false }];
    }
    input = new TextDecoder('utf-8').decode(input);
  }

  const text = String(input || '').trim();
  if (!text) return [];

  const re = new RegExp(
    PEM_BEGIN_TAG + '([A-Z0-9 ]+)' + PEM_DASH + '([\\s\\S]*?)' + PEM_END_TAG + '\\1' + PEM_DASH,
    'g'
  );

  const blocks = [];
  let match;
  while ((match = re.exec(text)) !== null) {
    const label = match[1].trim();
    const inner = match[2] || '';
    const isEncryptedHeader =
      label === 'ENCRYPTED ' + 'PRIVATE KEY' || /Proc-Type:\s*4,\s*ENCRYPTED/i.test(inner);
    if (isEncryptedHeader) {
      blocks.push({ label, derBytes: new Uint8Array(0), isEncryptedHeader: true });
      continue;
    }
    // Strip optional RFC 1421 armor headers (Key: Value lines before blank line)
    const bodyLines = inner
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.includes(':'));
    const derBytes = base64ToBytes(bodyLines.join(''));
    blocks.push({ label, derBytes, isEncryptedHeader: false });
  }

  if (blocks.length === 0) {
    // Try raw Base64 DER fallback
    const compact = text.replace(/[\s\r\n]/g, '');
    if (/^[A-Za-z0-9+/=_-]{32,}$/.test(compact)) {
      const derBytes = base64ToBytes(compact);
      if (derBytes[0] === 0x30) {
        blocks.push({ label: 'DER_BASE64', derBytes, isEncryptedHeader: false });
      }
    }
  }

  return blocks;
}

// ---------------------------------------------------------------------------
// 3. Deterministic ASN.1 DER/BER Reader & Minimal DER Encoder
// ---------------------------------------------------------------------------

export function readAsn1Node(bytes, startOffset = 0) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error('ASN.1 reader expects Uint8Array');
  }
  if (startOffset < 0 || startOffset >= bytes.length) {
    throw new Error(`ASN.1 offset out of bounds (${startOffset} >= ${bytes.length})`);
  }

  let ptr = startOffset;
  const b0 = bytes[ptr++];
  const tagClass = (b0 >>> 6) & 0x03;
  const constructed = Boolean(b0 & 0x20);
  let tagNumber = b0 & 0x1f;

  if (tagNumber === 0x1f) {
    tagNumber = 0;
    let guard = 0;
    while (ptr < bytes.length) {
      const tb = bytes[ptr++];
      tagNumber = tagNumber * 128 + (tb & 0x7f);
      guard += 1;
      if (guard > 6) throw new Error('ASN.1 high-tag-number overflow');
      if ((tb & 0x80) === 0) break;
    }
  }

  if (ptr >= bytes.length) {
    throw new Error('Unexpected EOF reading ASN.1 length byte');
  }

  const lenByte = bytes[ptr++];
  let length = 0;
  if (lenByte < 0x80) {
    length = lenByte;
  } else if (lenByte === 0x80) {
    throw new Error('Indefinite-length BER encoding is not valid in X.509 DER');
  } else {
    const octets = lenByte & 0x7f;
    if (octets > 4) {
      throw new Error(`ASN.1 length octets too large (${octets})`);
    }
    if (ptr + octets > bytes.length) {
      throw new Error('Unexpected EOF reading ASN.1 multi-byte length');
    }
    for (let i = 0; i < octets; i += 1) {
      length = length * 256 + bytes[ptr++];
    }
  }

  const contentStart = ptr;
  const contentEnd = contentStart + length;
  if (contentEnd > bytes.length) {
    throw new Error(`ASN.1 content truncated (need ${contentEnd}, have ${bytes.length})`);
  }

  return {
    tagClass,
    constructed,
    tagNumber,
    headerStart: startOffset,
    contentStart,
    contentEnd,
    length,
    bytes
  };
}

export function asn1RawBytes(node) {
  return node.bytes.subarray(node.headerStart, node.contentEnd);
}

export function asn1ContentBytes(node) {
  return node.bytes.subarray(node.contentStart, node.contentEnd);
}

export function asn1Children(node) {
  const kids = [];
  let cursor = node.contentStart;
  while (cursor < node.contentEnd) {
    const child = readAsn1Node(node.bytes, cursor);
    kids.push(child);
    cursor = child.contentEnd;
  }
  return kids;
}

export function decodeAsn1Oid(node) {
  if (node.tagClass !== 0 || node.tagNumber !== 6) {
    throw new Error(`Expected ASN.1 OID (tag 6), got class=${node.tagClass} tag=${node.tagNumber}`);
  }
  const buf = asn1ContentBytes(node);
  if (buf.length === 0) throw new Error('Empty ASN.1 OID');

  const arcs = [];
  let acc = 0n;
  let first = true;
  for (let i = 0; i < buf.length; i += 1) {
    const b = buf[i];
    acc = (acc << 7n) | BigInt(b & 0x7f);
    if ((b & 0x80) === 0) {
      if (first) {
        const arc0 = acc >= 80n ? 2n : acc / 40n;
        const arc1 = acc - arc0 * 40n;
        arcs.push(arc0.toString(), arc1.toString());
        first = false;
      } else {
        arcs.push(acc.toString());
      }
      acc = 0n;
    }
  }
  return arcs.join('.');
}

export function decodeAsn1IntegerUnsigned(node) {
  if (node.tagClass !== 0 || node.tagNumber !== 2) {
    throw new Error(`Expected ASN.1 INTEGER (tag 2), got tag=${node.tagNumber}`);
  }
  const raw = asn1ContentBytes(node);
  if (raw.length === 0) return new Uint8Array([0]);
  let idx = 0;
  while (idx < raw.length - 1 && raw[idx] === 0x00) {
    idx += 1;
  }
  return raw.subarray(idx);
}

export function bytesToBigInt(unsignedBytes) {
  let n = 0n;
  for (let i = 0; i < unsignedBytes.length; i += 1) {
    n = (n << 8n) | BigInt(unsignedBytes[i]);
  }
  return n;
}

export function bigIntToFixedBytes(val, byteLen) {
  const out = new Uint8Array(byteLen);
  let cur = val;
  for (let i = byteLen - 1; i >= 0; i -= 1) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

export function unsignedBitLength(unsignedBytes) {
  if (!unsignedBytes || unsignedBytes.length === 0) return 0;
  let firstIdx = 0;
  while (firstIdx < unsignedBytes.length && unsignedBytes[firstIdx] === 0) {
    firstIdx += 1;
  }
  if (firstIdx >= unsignedBytes.length) return 0;
  const msb = unsignedBytes[firstIdx];
  const topBits = 32 - Math.clz32(msb);
  return (unsignedBytes.length - firstIdx - 1) * 8 + topBits;
}

export function decodeAsn1BitString(node) {
  if (node.tagClass !== 0 || node.tagNumber !== 3) {
    throw new Error(`Expected ASN.1 BIT STRING (tag 3), got tag=${node.tagNumber}`);
  }
  const raw = asn1ContentBytes(node);
  if (raw.length === 0) return { unusedBits: 0, payload: new Uint8Array(0) };
  return {
    unusedBits: raw[0],
    payload: raw.subarray(1)
  };
}

export function decodeAsn1String(node) {
  const raw = asn1ContentBytes(node);
  if (node.tagClass === 0 && node.tagNumber === 30) {
    // BMPString (UTF-16BE)
    let out = '';
    for (let i = 0; i + 1 < raw.length; i += 2) {
      out += String.fromCharCode((raw[i] << 8) | raw[i + 1]);
    }
    return out;
  }
  if (node.tagClass === 0 && node.tagNumber === 28) {
    // UniversalString (UTF-32BE)
    let out = '';
    for (let i = 0; i + 3 < raw.length; i += 4) {
      const cp = ((raw[i] << 24) >>> 0) + (raw[i + 1] << 16) + (raw[i + 2] << 8) + raw[i + 3];
      out += String.fromCodePoint(cp);
    }
    return out;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(raw);
}

export function decodeAsn1Time(node) {
  const str = decodeAsn1String(node).trim();
  if (node.tagClass === 0 && node.tagNumber === 23) {
    // UTCTime: YYMMDDHHMM[SS]Z
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(str);
    if (!m) throw new Error(`Invalid ASN.1 UTCTime: ${str}`);
    const yy = Number(m[1]);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    const iso = `${year}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] || '00'}Z`;
    return new Date(iso);
  }
  if (node.tagClass === 0 && node.tagNumber === 24) {
    // GeneralizedTime: YYYYMMDDHHMM[SS[.fff]]Z
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.(\d{1,3})\d*)?Z$/.exec(str);
    if (!m) throw new Error(`Invalid ASN.1 GeneralizedTime: ${str}`);
    const ms = m[7] ? `.${m[7].padEnd(3, '0')}` : '';
    const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] || '00'}${ms}Z`;
    return new Date(iso);
  }
  throw new Error(`Unsupported ASN.1 Time tag: ${node.tagNumber}`);
}

// Minimal DER Builders for Canonical SPKI Reconstruction
export function derEncodeLength(len) {
  if (len < 0x80) return new Uint8Array([len]);
  const bytes = [];
  let rem = len;
  while (rem > 0) {
    bytes.unshift(rem & 0xff);
    rem = Math.floor(rem / 256);
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

export function derConcat(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function derNode(tagByte, contentBytes) {
  return derConcat(new Uint8Array([tagByte]), derEncodeLength(contentBytes.length), contentBytes);
}

export function derSequence(...items) {
  return derNode(0x30, derConcat(...items));
}

export function derSet(...items) {
  return derNode(0x31, derConcat(...items));
}

export function derNull() {
  return new Uint8Array([0x05, 0x00]);
}

export function derIntegerUnsigned(unsignedBytes) {
  let start = 0;
  while (start < unsignedBytes.length - 1 && unsignedBytes[start] === 0) start += 1;
  const trimmed = unsignedBytes.subarray(start);
  const needsZero = (trimmed[0] & 0x80) !== 0;
  const body = needsZero ? derConcat(new Uint8Array([0x00]), trimmed) : trimmed;
  return derNode(0x02, body);
}

export function derBitString(payloadBytes, unusedBits = 0) {
  return derNode(0x03, derConcat(new Uint8Array([unusedBits & 0xff]), payloadBytes));
}

export function derOctetString(payloadBytes) {
  return derNode(0x04, payloadBytes);
}

export function derOid(oidStr) {
  const parts = oidStr.split('.').map((s) => BigInt(s));
  if (parts.length < 2) throw new Error(`Invalid OID: ${oidStr}`);
  const out = [];
  const firstVal = parts[0] * 40n + parts[1];
  const pushBase128 = (val) => {
    if (val === 0n) {
      out.push(0);
      return;
    }
    const tmp = [];
    let cur = val;
    while (cur > 0n) {
      tmp.unshift(Number(cur & 0x7fn));
      cur >>= 7n;
    }
    for (let i = 0; i < tmp.length - 1; i += 1) tmp[i] |= 0x80;
    out.push(...tmp);
  };
  pushBase128(firstVal);
  for (let i = 2; i < parts.length; i += 1) {
    pushBase128(parts[i]);
  }
  return derNode(0x06, new Uint8Array(out));
}

// ---------------------------------------------------------------------------
// 4. Pure-JS BigInt Math for NIST P-256 / P-384 & RSA Key Consistency
// ---------------------------------------------------------------------------

const EC_CURVES = {
  '1.2.840.10045.3.1.7': {
    name: 'P-256',
    alias: 'prime256v1',
    coordBytes: 32,
    bits: 256,
    p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
    a: 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffcn,
    b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
    gx: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
    gy: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n
  },
  '1.3.132.0.34': {
    name: 'P-384',
    alias: 'secp384r1',
    coordBytes: 48,
    bits: 384,
    p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
    a: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffcn,
    b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
    gx: 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n,
    gy: 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn
  },
  '1.3.132.0.35': {
    name: 'P-521',
    alias: 'secp521r1',
    coordBytes: 66,
    bits: 521
  },
  '1.3.132.0.10': {
    name: 'secp256k1',
    alias: 'secp256k1',
    coordBytes: 32,
    bits: 256
  }
};

function modPos(a, p) {
  const r = a % p;
  return r >= 0n ? r : r + p;
}

function modInv(a, p) {
  let t = 0n;
  let newT = 1n;
  let r = p;
  let newR = modPos(a, p);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) throw new Error('Scalar not invertible');
  return t < 0n ? t + p : t;
}

export function modPow(base, exp, mod) {
  if (mod === 1n) return 0n;
  let result = 1n;
  let b = modPos(base, mod);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

function ecPointAdd(P, Q, curve) {
  if (!P) return Q;
  if (!Q) return P;
  const { p, a } = curve;
  if (P.x === Q.x) {
    if (modPos(P.y + Q.y, p) === 0n) return null;
    const num = modPos(3n * P.x * P.x + a, p);
    const den = modInv(2n * P.y, p);
    const lam = modPos(num * den, p);
    const x3 = modPos(lam * lam - 2n * P.x, p);
    const y3 = modPos(lam * (P.x - x3) - P.y, p);
    return { x: x3, y: y3 };
  }
  const num = modPos(Q.y - P.y, p);
  const den = modInv(Q.x - P.x, p);
  const lam = modPos(num * den, p);
  const x3 = modPos(lam * lam - P.x - Q.x, p);
  const y3 = modPos(lam * (P.x - x3) - P.y, p);
  return { x: x3, y: y3 };
}

export function deriveEcUncompressedPoint(curveOid, scalarBytes) {
  const curve = EC_CURVES[curveOid];
  if (!curve || !curve.p) return null;
  let k = bytesToBigInt(scalarBytes);
  if (k <= 0n) throw new Error('Invalid EC private scalar');
  let R = null;
  let addend = { x: curve.gx, y: curve.gy };
  while (k > 0n) {
    if (k & 1n) R = ecPointAdd(R, addend, curve);
    addend = ecPointAdd(addend, addend, curve);
    k >>= 1n;
  }
  if (!R) throw new Error('EC scalar multiplication hit point at infinity');
  return derConcat(
    new Uint8Array([0x04]),
    bigIntToFixedBytes(R.x, curve.coordBytes),
    bigIntToFixedBytes(R.y, curve.coordBytes)
  );
}

// ---------------------------------------------------------------------------
// 5. OID Dictionaries, Distinguished Name & SubjectPublicKeyInfo Decoders
// ---------------------------------------------------------------------------

const OID_SIG_ALGS = {
  '1.2.840.113549.1.1.4': { name: 'md5WithRSAEncryption', weak: true, hash: 'MD5' },
  '1.2.840.113549.1.1.5': { name: 'sha1WithRSAEncryption', weak: true, hash: 'SHA-1' },
  '1.2.840.113549.1.1.11': { name: 'sha256WithRSAEncryption', weak: false, hash: 'SHA-256' },
  '1.2.840.113549.1.1.12': { name: 'sha384WithRSAEncryption', weak: false, hash: 'SHA-384' },
  '1.2.840.113549.1.1.13': { name: 'sha512WithRSAEncryption', weak: false, hash: 'SHA-512' },
  '1.2.840.113549.1.1.10': { name: 'RSASSA-PSS', weak: false, hash: 'PSS' },
  '1.2.840.10045.4.1': { name: 'ecdsa-with-SHA1', weak: true, hash: 'SHA-1' },
  '1.2.840.10045.4.3.2': { name: 'ecdsa-with-SHA256', weak: false, hash: 'SHA-256' },
  '1.2.840.10045.4.3.3': { name: 'ecdsa-with-SHA384', weak: false, hash: 'SHA-384' },
  '1.2.840.10045.4.3.4': { name: 'ecdsa-with-SHA512', weak: false, hash: 'SHA-512' },
  '1.3.101.112': { name: 'Ed25519', weak: false, hash: 'PureEdDSA' },
  '1.3.101.113': { name: 'Ed448', weak: false, hash: 'PureEdDSA' }
};

const OID_DN_ATTRS = {
  '2.5.4.3': 'CN',
  '2.5.4.6': 'C',
  '2.5.4.7': 'L',
  '2.5.4.8': 'ST',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
  '2.5.4.5': 'serialNumber',
  '1.2.840.113549.1.9.1': 'emailAddress'
};

const OID_EKU = {
  '1.3.6.1.5.5.7.3.1': 'serverAuth',
  '1.3.6.1.5.5.7.3.2': 'clientAuth',
  '1.3.6.1.5.5.7.3.3': 'codeSigning',
  '1.3.6.1.5.5.7.3.4': 'emailProtection',
  '1.3.6.1.5.5.7.3.8': 'timeStamping',
  '1.3.6.1.5.5.7.3.9': 'OCSPSigning'
};

const KEY_USAGE_BITS = [
  'digitalSignature',
  'nonRepudiation',
  'keyEncipherment',
  'dataEncipherment',
  'keyAgreement',
  'keyCertSign',
  'cRLSign',
  'encipherOnly',
  'decipherOnly'
];

export function decodeX509Name(nameNode) {
  const rdns = asn1Children(nameNode);
  const parts = [];
  const canonicalRdns = [];
  const attrs = {};

  for (const rdnSet of rdns) {
    const atvs = asn1Children(rdnSet);
    const setTokens = [];
    for (const atv of atvs) {
      const kids = asn1Children(atv);
      if (kids.length < 2) continue;
      const oid = decodeAsn1Oid(kids[0]);
      const val = decodeAsn1String(kids[1]).trim();
      const shortKey = OID_DN_ATTRS[oid] || oid;
      if (!(shortKey in attrs)) {
        attrs[shortKey] = val;
      }
      parts.push(`${shortKey}=${val}`);
      setTokens.push(`${oid}=${val.replace(/\s+/g, ' ').toLowerCase()}`);
    }
    setTokens.sort();
    canonicalRdns.push(setTokens.join('+'));
  }

  return {
    text: parts.join(', '),
    CN: attrs.CN || '',
    O: attrs.O || '',
    OU: attrs.OU || '',
    C: attrs.C || '',
    serialNumber: attrs.serialNumber || '',
    attrs,
    canonical: canonicalRdns.join('|'),
    rawDerHex: bytesToHexUpper(asn1RawBytes(nameNode))
  };
}

export function decodeSubjectPublicKeyInfo(spkiNode) {
  const rawSpki = asn1RawBytes(spkiNode);
  const spkiSha256 = sha256Bytes(rawSpki);
  const spkiSha256Base64 = bytesToBase64(spkiSha256);
  const spkiSha256Hex = bytesToHexUpper(spkiSha256);

  const kids = asn1Children(spkiNode);
  if (kids.length < 2) {
    throw new Error('Malformed SubjectPublicKeyInfo SEQUENCE');
  }
  const algKids = asn1Children(kids[0]);
  const algOid = decodeAsn1Oid(algKids[0]);
  const { payload: pubBitPayload } = decodeAsn1BitString(kids[1]);

  if (algOid === '1.2.840.113549.1.1.1' || algOid === '1.2.840.113549.1.1.10') {
    const rsaSeq = readAsn1Node(pubBitPayload, 0);
    const rsaKids = asn1Children(rsaSeq);
    if (rsaKids.length < 2) throw new Error('Malformed RSAPublicKey');
    const modulusBytes = decodeAsn1IntegerUnsigned(rsaKids[0]);
    const exponentBytes = decodeAsn1IntegerUnsigned(rsaKids[1]);
    const bitLength = unsignedBitLength(modulusBytes);
    const exponentDec = bytesToBigInt(exponentBytes).toString(10);
    const modulusHex = bytesToHexUpper(modulusBytes);
    return {
      keyType: 'RSA',
      algorithmOid: algOid,
      bitLength,
      curve: null,
      exponentDec,
      publicPreviewHex: modulusHex.slice(0, 32) + '...' + modulusHex.slice(-16),
      keyMatchId: `RSA:${modulusHex}:${bytesToHexUpper(exponentBytes)}`,
      spkiSha256Base64,
      spkiSha256Hex
    };
  }

  if (algOid === '1.2.840.10045.2.1') {
    if (algKids.length < 2) throw new Error('Missing EC curve OID in SubjectPublicKeyInfo');
    const curveOid = decodeAsn1Oid(algKids[1]);
    const curveMeta = EC_CURVES[curveOid] || { name: curveOid, bits: (pubBitPayload.length - 1) * 4 };
    const pointHex = bytesToHexUpper(pubBitPayload);
    return {
      keyType: 'EC',
      algorithmOid: algOid,
      bitLength: curveMeta.bits,
      curve: curveMeta.name,
      curveOid,
      exponentDec: null,
      publicPreviewHex: pointHex.slice(0, 34) + '...' + pointHex.slice(-16),
      keyMatchId: `EC:${curveOid}:${pointHex}`,
      spkiSha256Base64,
      spkiSha256Hex
    };
  }

  if (algOid === '1.3.101.112' || algOid === '1.3.101.113') {
    const isEd25519 = algOid === '1.3.101.112';
    const pubHex = bytesToHexUpper(pubBitPayload);
    return {
      keyType: isEd25519 ? 'Ed25519' : 'Ed448',
      algorithmOid: algOid,
      bitLength: isEd25519 ? 256 : 448,
      curve: isEd25519 ? 'Ed25519' : 'Ed448',
      exponentDec: null,
      publicPreviewHex: pubHex,
      keyMatchId: `OKP:${algOid}:${pubHex}`,
      spkiSha256Base64,
      spkiSha256Hex
    };
  }

  const fallbackHex = bytesToHexUpper(pubBitPayload);
  return {
    keyType: `OID(${algOid})`,
    algorithmOid: algOid,
    bitLength: pubBitPayload.length * 8,
    curve: null,
    exponentDec: null,
    publicPreviewHex: fallbackHex.slice(0, 32),
    keyMatchId: `RAW:${algOid}:${fallbackHex}`,
    spkiSha256Base64,
    spkiSha256Hex
  };
}

// ---------------------------------------------------------------------------
// 6. X.509 v3 Certificate, PKCS#10 CSR & Private Key Decoders
// ---------------------------------------------------------------------------

function formatIpBytes(octets) {
  if (octets.length === 4) {
    return `${octets[0]}.${octets[1]}.${octets[2]}.${octets[3]}`;
  }
  if (octets.length === 16) {
    const groups = [];
    for (let i = 0; i < 16; i += 2) {
      groups.push(((octets[i] << 8) | octets[i + 1]).toString(16));
    }
    return groups.join(':').toLowerCase();
  }
  return bytesToHexUpper(octets);
}

function decodeSanGeneralNames(extnBytes) {
  const seq = readAsn1Node(extnBytes, 0);
  const items = asn1Children(seq);
  const dnsNames = [];
  const ipAddresses = [];
  const uris = [];

  for (const gn of items) {
    if (gn.tagClass === 2 && gn.tagNumber === 2) {
      dnsNames.push(decodeAsn1String(gn).trim());
    } else if (gn.tagClass === 2 && gn.tagNumber === 7) {
      ipAddresses.push(formatIpBytes(asn1ContentBytes(gn)));
    } else if (gn.tagClass === 2 && gn.tagNumber === 6) {
      uris.push(decodeAsn1String(gn).trim());
    }
  }
  return { dnsNames, ipAddresses, uris };
}

function decodeX509Extensions(extSeqNode) {
  const result = {
    san: { dnsNames: [], ipAddresses: [], uris: [] },
    hasSanExtension: false,
    basicConstraints: { isCA: false, pathLenConstraint: null, present: false },
    keyUsage: [],
    extendedKeyUsage: [],
    skiHex: '',
    akiHex: ''
  };

  for (const extNode of asn1Children(extSeqNode)) {
    const kids = asn1Children(extNode);
    if (kids.length < 2) continue;
    const extOid = decodeAsn1Oid(kids[0]);
    const valNode = kids[kids.length - 1];
    const extValBytes = asn1ContentBytes(valNode);

    if (extOid === '2.5.29.17') {
      result.hasSanExtension = true;
      result.san = decodeSanGeneralNames(extValBytes);
    } else if (extOid === '2.5.29.19') {
      result.basicConstraints.present = true;
      const bcSeq = readAsn1Node(extValBytes, 0);
      for (const bcChild of asn1Children(bcSeq)) {
        if (bcChild.tagClass === 0 && bcChild.tagNumber === 1) {
          const b = asn1ContentBytes(bcChild);
          result.basicConstraints.isCA = b.length > 0 && b[0] !== 0x00;
        } else if (bcChild.tagClass === 0 && bcChild.tagNumber === 2) {
          result.basicConstraints.pathLenConstraint = Number(
            bytesToBigInt(decodeAsn1IntegerUnsigned(bcChild))
          );
        }
      }
    } else if (extOid === '2.5.29.15') {
      const bsNode = readAsn1Node(extValBytes, 0);
      const { unusedBits, payload } = decodeAsn1BitString(bsNode);
      const totalBits = payload.length * 8 - unusedBits;
      for (let bit = 0; bit < Math.min(totalBits, KEY_USAGE_BITS.length); bit += 1) {
        const byteIdx = bit >>> 3;
        const mask = 0x80 >>> (bit & 7);
        if ((payload[byteIdx] & mask) !== 0) {
          result.keyUsage.push(KEY_USAGE_BITS[bit]);
        }
      }
    } else if (extOid === '2.5.29.37') {
      const ekuSeq = readAsn1Node(extValBytes, 0);
      for (const oidNode of asn1Children(ekuSeq)) {
        const oid = decodeAsn1Oid(oidNode);
        result.extendedKeyUsage.push(OID_EKU[oid] || oid);
      }
    } else if (extOid === '2.5.29.14') {
      const oct = readAsn1Node(extValBytes, 0);
      result.skiHex = bytesToHexUpper(asn1ContentBytes(oct));
    } else if (extOid === '2.5.29.35') {
      const akiSeq = readAsn1Node(extValBytes, 0);
      for (const akiChild of asn1Children(akiSeq)) {
        if (akiChild.tagClass === 2 && akiChild.tagNumber === 0) {
          result.akiHex = bytesToHexUpper(asn1ContentBytes(akiChild));
        }
      }
    }
  }

  return result;
}

export function parseX509CertificateDer(derBytes, options = {}) {
  const now = options.now instanceof Date ? options.now : new Date();
  const root = readAsn1Node(derBytes, 0);
  if (root.tagClass !== 0 || root.tagNumber !== 16) {
    throw new Error('X.509 Certificate root must be ASN.1 SEQUENCE');
  }
  const certBytes = asn1RawBytes(root);
  const topKids = asn1Children(root);
  if (topKids.length < 3) {
    throw new Error('Malformed X.509 Certificate outer SEQUENCE');
  }

  const tbs = topKids[0];
  const outerSigAlgKids = asn1Children(topKids[1]);
  const sigOid = decodeAsn1Oid(outerSigAlgKids[0]);
  const sigMeta = OID_SIG_ALGS[sigOid] || { name: sigOid, weak: false, hash: 'UNKNOWN' };

  const tbsKids = asn1Children(tbs);
  let idx = 0;
  let version = 1;
  if (tbsKids[0] && tbsKids[0].tagClass === 2 && tbsKids[0].tagNumber === 0) {
    const vKids = asn1Children(tbsKids[0]);
    if (vKids[0]) {
      version = Number(bytesToBigInt(decodeAsn1IntegerUnsigned(vKids[0]))) + 1;
    }
    idx = 1;
  }

  const serialUnsigned = decodeAsn1IntegerUnsigned(tbsKids[idx]);
  const serialNumberHex = bytesToHexUpper(serialUnsigned);
  const serialNumberColon = hexToColonSeparated(serialNumberHex);

  const issuer = decodeX509Name(tbsKids[idx + 2]);
  const validityKids = asn1Children(tbsKids[idx + 3]);
  const notBeforeDate = decodeAsn1Time(validityKids[0]);
  const notAfterDate = decodeAsn1Time(validityKids[1]);
  const subject = decodeX509Name(tbsKids[idx + 4]);
  const spki = decodeSubjectPublicKeyInfo(tbsKids[idx + 5]);

  let extensions = {
    san: { dnsNames: [], ipAddresses: [], uris: [] },
    hasSanExtension: false,
    basicConstraints: { isCA: false, pathLenConstraint: null, present: false },
    keyUsage: [],
    extendedKeyUsage: [],
    skiHex: '',
    akiHex: ''
  };

  for (let k = idx + 6; k < tbsKids.length; k += 1) {
    const extra = tbsKids[k];
    if (extra.tagClass === 2 && extra.tagNumber === 3) {
      const extWrapper = asn1Children(extra);
      if (extWrapper[0]) {
        extensions = decodeX509Extensions(extWrapper[0]);
      }
    }
  }

  const sha256Digest = sha256Bytes(certBytes);
  const sha1Digest = sha1Bytes(certBytes);
  const sha256FingerprintHex = bytesToHexUpper(sha256Digest);
  const sha1FingerprintHex = bytesToHexUpper(sha1Digest);

  const msPerDay = 86400000;
  const daysRemaining = Math.floor((notAfterDate.getTime() - now.getTime()) / msPerDay);
  const validityDaysTotal = Math.round((notAfterDate.getTime() - notBeforeDate.getTime()) / msPerDay);
  const isExpired = now.getTime() > notAfterDate.getTime();
  const isNotYetValid = now.getTime() < notBeforeDate.getTime();
  const isSelfIssued =
    subject.canonical === issuer.canonical &&
    (!extensions.akiHex || !extensions.skiHex || extensions.akiHex === extensions.skiHex);

  return {
    kind: 'CERTIFICATE',
    version,
    serialNumberHex,
    serialNumberColon,
    signatureOid: sigOid,
    signatureAlgorithm: sigMeta.name,
    signatureWeak: sigMeta.weak,
    issuer,
    subject,
    notBefore: notBeforeDate.toISOString(),
    notAfter: notAfterDate.toISOString(),
    daysRemaining,
    validityDaysTotal,
    isExpired,
    isNotYetValid,
    isSelfIssued,
    spki,
    san: extensions.san,
    hasSanExtension: extensions.hasSanExtension,
    basicConstraints: extensions.basicConstraints,
    keyUsage: extensions.keyUsage,
    extendedKeyUsage: extensions.extendedKeyUsage,
    skiHex: extensions.skiHex,
    akiHex: extensions.akiHex,
    sha256FingerprintHex,
    sha256FingerprintColon: hexToColonSeparated(sha256FingerprintHex),
    sha1FingerprintHex,
    sha1FingerprintColon: hexToColonSeparated(sha1FingerprintHex),
    normalizedPem: wrapPemBlock('CERTIFICATE', certBytes)
  };
}

export function parsePkcs10CsrDer(derBytes) {
  const root = readAsn1Node(derBytes, 0);
  const topKids = asn1Children(root);
  if (topKids.length < 3) throw new Error('Malformed PKCS#10 CSR');
  const reqInfo = topKids[0];
  const sigAlgKids = asn1Children(topKids[1]);
  const sigOid = decodeAsn1Oid(sigAlgKids[0]);
  const sigMeta = OID_SIG_ALGS[sigOid] || { name: sigOid, weak: false };

  const infoKids = asn1Children(reqInfo);
  if (infoKids.length < 3) throw new Error('Malformed CertificationRequestInfo');
  const subject = decodeX509Name(infoKids[1]);
  const spki = decodeSubjectPublicKeyInfo(infoKids[2]);

  // Extract optional extensionRequest (1.2.840.113549.1.9.14) inside attributes [0]
  let requestedSan = { dnsNames: [], ipAddresses: [], uris: [] };
  if (infoKids[3] && infoKids[3].tagClass === 2 && infoKids[3].tagNumber === 0) {
    for (const attrSeq of asn1Children(infoKids[3])) {
      const attrKids = asn1Children(attrSeq);
      if (attrKids.length >= 2 && decodeAsn1Oid(attrKids[0]) === '1.2.840.113549.1.9.14') {
        const setKids = asn1Children(attrKids[1]);
        if (setKids[0]) {
          const extParsed = decodeX509Extensions(setKids[0]);
          requestedSan = extParsed.san;
        }
      }
    }
  }

  return {
    kind: 'CSR',
    subject,
    signatureOid: sigOid,
    signatureAlgorithm: sigMeta.name,
    spki,
    san: requestedSan
  };
}

function decodeRsaPrivateKeySeq(seqNode, containerFormat) {
  const kids = asn1Children(seqNode);
  if (kids.length < 4) {
    throw new Error('Malformed RSAPrivateKey ASN.1 structure');
  }
  const modulusBytes = decodeAsn1IntegerUnsigned(kids[1]);
  const exponentBytes = decodeAsn1IntegerUnsigned(kids[2]);
  const privExpBytes = decodeAsn1IntegerUnsigned(kids[3]);

  const nBig = bytesToBigInt(modulusBytes);
  const eBig = bytesToBigInt(exponentBytes);
  const dBig = bytesToBigInt(privExpBytes);

  // Mathematical consistency proof without ever exposing dBig: 2^(e*d) === 2 (mod n)
  let internalConsistent = false;
  if (nBig > 3n && eBig > 1n && dBig > 1n) {
    internalConsistent = modPow(2n, eBig * dBig, nBig) === 2n;
  }

  // Reconstruct canonical X.509 SubjectPublicKeyInfo DER
  const rsaPubDer = derSequence(derIntegerUnsigned(modulusBytes), derIntegerUnsigned(exponentBytes));
  const spkiDer = derSequence(
    derSequence(derOid('1.2.840.113549.1.1.1'), derNull()),
    derBitString(rsaPubDer, 0)
  );
  const spkiNode = readAsn1Node(spkiDer, 0);
  const spki = decodeSubjectPublicKeyInfo(spkiNode);

  return {
    kind: 'PRIVATE_KEY',
    containerFormat,
    internalConsistent,
    spki
  };
}

function decodeEcPrivateKeySeq(seqNode, containerFormat, outerCurveOid = null) {
  const kids = asn1Children(seqNode);
  if (kids.length < 2) throw new Error('Malformed ECPrivateKey ASN.1 structure');
  const scalarBytes = asn1ContentBytes(kids[1]);

  let curveOid = outerCurveOid;
  let embeddedPubPoint = null;

  for (let i = 2; i < kids.length; i += 1) {
    const child = kids[i];
    if (child.tagClass === 2 && child.tagNumber === 0) {
      const cKids = asn1Children(child);
      if (cKids[0]) curveOid = decodeAsn1Oid(cKids[0]);
    } else if (child.tagClass === 2 && child.tagNumber === 1) {
      const bKids = asn1Children(child);
      if (bKids[0]) {
        embeddedPubPoint = decodeAsn1BitString(bKids[0]).payload;
      }
    }
  }

  if (!curveOid) {
    throw new Error('ECPrivateKey missing namedCurve OID');
  }

  let derivedPoint = null;
  if (EC_CURVES[curveOid] && EC_CURVES[curveOid].p) {
    derivedPoint = deriveEcUncompressedPoint(curveOid, scalarBytes);
  }

  const finalPoint = embeddedPubPoint || derivedPoint;
  if (!finalPoint) {
    throw new Error(`ECPrivateKey missing public point for curve ${curveOid}`);
  }

  let internalConsistent = true;
  if (embeddedPubPoint && derivedPoint) {
    internalConsistent = bytesToHexUpper(embeddedPubPoint) === bytesToHexUpper(derivedPoint);
  }

  const spkiDer = derSequence(
    derSequence(derOid('1.2.840.10045.2.1'), derOid(curveOid)),
    derBitString(finalPoint, 0)
  );
  const spki = decodeSubjectPublicKeyInfo(readAsn1Node(spkiDer, 0));

  return {
    kind: 'PRIVATE_KEY',
    containerFormat,
    internalConsistent,
    spki
  };
}

export function parsePrivateKeyOrSpkiDer(derBytes, labelHint = '') {
  const root = readAsn1Node(derBytes, 0);
  const kids = asn1Children(root);

  if (labelHint === 'PUBLIC KEY') {
    return {
      kind: 'PUBLIC_KEY',
      containerFormat: 'SPKI',
      internalConsistent: true,
      spki: decodeSubjectPublicKeyInfo(root)
    };
  }

  if (labelHint === 'RSA ' + 'PRIVATE KEY') {
    return decodeRsaPrivateKeySeq(root, 'PKCS#1_RSA');
  }

  if (labelHint === 'EC ' + 'PRIVATE KEY') {
    return decodeEcPrivateKeySeq(root, 'SEC1_EC', null);
  }

  // Detect PKCS#8 PrivateKeyInfo: SEQUENCE { version INTEGER(0), algorithm AlgorithmIdentifier, privateKey OCTET STRING, ... }
  if (
    kids.length >= 3 &&
    kids[0].tagClass === 0 &&
    kids[0].tagNumber === 2 &&
    kids[1].tagClass === 0 &&
    kids[1].tagNumber === 16 &&
    kids[2].tagClass === 0 &&
    kids[2].tagNumber === 4
  ) {
    const algKids = asn1Children(kids[1]);
    const algOid = decodeAsn1Oid(algKids[0]);
    const privOctets = asn1ContentBytes(kids[2]);

    if (algOid === '1.2.840.113549.1.1.1' || algOid === '1.2.840.113549.1.1.10') {
      const innerSeq = readAsn1Node(privOctets, 0);
      return decodeRsaPrivateKeySeq(innerSeq, 'PKCS#8_RSA');
    }

    if (algOid === '1.2.840.10045.2.1') {
      const outerCurveOid = algKids[1] ? decodeAsn1Oid(algKids[1]) : null;
      const innerSeq = readAsn1Node(privOctets, 0);
      return decodeEcPrivateKeySeq(innerSeq, 'PKCS#8_EC', outerCurveOid);
    }

    if (algOid === '1.3.101.112' || algOid === '1.3.101.113') {
      // OneAsymmetricKey (RFC 8410) optional [1] publicKey BIT STRING
      let pubKeyBytes = null;
      for (let i = 3; i < kids.length; i += 1) {
        if (kids[i].tagClass === 2 && kids[i].tagNumber === 1) {
          pubKeyBytes = asn1ContentBytes(kids[i]);
          if (pubKeyBytes[0] === 0x00 && pubKeyBytes.length === 33) {
            pubKeyBytes = pubKeyBytes.subarray(1);
          }
        }
      }
      if (pubKeyBytes) {
        const spkiDer = derSequence(derSequence(derOid(algOid)), derBitString(pubKeyBytes, 0));
        return {
          kind: 'PRIVATE_KEY',
          containerFormat: 'PKCS#8_OKP',
          internalConsistent: true,
          spki: decodeSubjectPublicKeyInfo(readAsn1Node(spkiDer, 0))
        };
      }
    }
  }

  // Fallback heuristics for unlabelled DER
  if (kids.length >= 8 && kids[0].tagNumber === 2 && kids[1].tagNumber === 2 && kids[2].tagNumber === 2) {
    return decodeRsaPrivateKeySeq(root, 'PKCS#1_RSA');
  }
  if (kids.length >= 2 && kids[0].tagNumber === 2 && kids[1].tagNumber === 4) {
    return decodeEcPrivateKeySeq(root, 'SEC1_EC', null);
  }
  if (kids.length === 2 && kids[0].tagNumber === 16 && kids[1].tagNumber === 3) {
    return {
      kind: 'PUBLIC_KEY',
      containerFormat: 'SPKI',
      internalConsistent: true,
      spki: decodeSubjectPublicKeyInfo(root)
    };
  }

  throw new Error('Unrecognized key ASN.1 DER structure');
}

// ---------------------------------------------------------------------------
// 7. RFC 6125 Hostname & IP SAN Wildcard Matcher (`matchHostnameSan`)
// ---------------------------------------------------------------------------

function isIpv4Literal(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return false;
  return [m[1], m[2], m[3], m[4]].every((oct) => Number(oct) <= 255);
}

function isIpv6Literal(host) {
  return host.includes(':');
}

export function matchHostnameSan(rawHostname, cert) {
  const cleanHost = String(rawHostname || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .split(':')[0]
    .replace(/\.$/, '')
    .toLowerCase();

  if (!cleanHost) {
    return { checked: false, matched: true, matchedPattern: null, reasonCode: null };
  }

  const dnsList = (cert.san?.dnsNames || []).map((d) => d.trim().replace(/\.$/, '').toLowerCase());
  const ipList = (cert.san?.ipAddresses || []).map((ip) => ip.trim().toLowerCase());

  if (isIpv4Literal(cleanHost) || isIpv6Literal(cleanHost)) {
    const exactIp = ipList.find((ip) => ip === cleanHost);
    if (exactIp) {
      return { checked: true, matched: true, matchedPattern: `IP:${exactIp}`, reasonCode: null };
    }
    const wronglyInDns = dnsList.includes(cleanHost);
    return {
      checked: true,
      matched: false,
      matchedPattern: null,
      reasonCode: wronglyInDns ? 'IP_IN_DNS_SAN_TRAP' : 'IP_SAN_MISMATCH',
      cleanHost
    };
  }

  if (!cert.hasSanExtension || (dnsList.length === 0 && ipList.length === 0)) {
    return {
      checked: true,
      matched: false,
      matchedPattern: null,
      reasonCode: 'MISSING_SAN_EXTENSION',
      cleanHost
    };
  }

  // 1. Exact DNS match
  if (dnsList.includes(cleanHost)) {
    return { checked: true, matched: true, matchedPattern: `DNS:${cleanHost}`, reasonCode: null, cleanHost };
  }

  // 2. RFC 6125 §6.4.3 Wildcard evaluation (`*.base.tld`)
  const hostLabels = cleanHost.split('.');
  let apexTrapPattern = null;
  let multiLevelTrapPattern = null;

  for (const pattern of dnsList) {
    if (!pattern.startsWith('*.')) continue;
    const suffix = pattern.slice(2);
    const suffixLabels = suffix.split('.');

    // Broad wildcard like `*.com` is forbidden by CABF / RFC 6125
    if (suffixLabels.length < 2) continue;

    if (cleanHost === suffix) {
      apexTrapPattern = pattern;
      continue;
    }

    if (cleanHost.endsWith('.' + suffix)) {
      const prefixLabels = hostLabels.slice(0, hostLabels.length - suffixLabels.length);
      if (prefixLabels.length === 1 && prefixLabels[0].length > 0) {
        return {
          checked: true,
          matched: true,
          matchedPattern: `DNS:${pattern}`,
          reasonCode: null,
          cleanHost
        };
      }
      if (prefixLabels.length > 1) {
        multiLevelTrapPattern = pattern;
      }
    }
  }

  if (apexTrapPattern) {
    return {
      checked: true,
      matched: false,
      matchedPattern: null,
      reasonCode: 'WILDCARD_APEX_TRAP',
      trapPattern: apexTrapPattern,
      cleanHost
    };
  }

  if (multiLevelTrapPattern) {
    return {
      checked: true,
      matched: false,
      matchedPattern: null,
      reasonCode: 'WILDCARD_MULTILEVEL_TRAP',
      trapPattern: multiLevelTrapPattern,
      cleanHost
    };
  }

  return {
    checked: true,
    matched: false,
    matchedPattern: null,
    reasonCode: 'HOSTNAME_SAN_MISMATCH',
    cleanHost
  };
}

// ---------------------------------------------------------------------------
// 8. Chain Topology Healer (`auditAndOrderCertChain`)
// ---------------------------------------------------------------------------

function isCertIssuerOf(child, parent) {
  if (child.sha256FingerprintHex === parent.sha256FingerprintHex) return false;
  if (child.issuer.canonical !== parent.subject.canonical) return false;
  if (parent.basicConstraints.present && !parent.basicConstraints.isCA) return false;
  if (child.akiHex && parent.skiHex && child.akiHex !== parent.skiHex) return false;
  return true;
}

export function auditAndOrderCertChain(rawCerts, options = {}) {
  const stripRoot = options.stripRoot !== false;
  const preferredKeyMatchId = options.preferredKeyMatchId || null;

  if (!Array.isArray(rawCerts) || rawCerts.length === 0) {
    return {
      uniqueCerts: [],
      orderedChain: [],
      healedCerts: [],
      healedFullchainPem: '',
      leafCert: null,
      duplicateCount: 0,
      orphanCerts: [],
      wasLeafNotFirst: false,
      wasOrderScrambled: false,
      hadBundledRootCa: false,
      missingIntermediate: false,
      missingLeafCert: false
    };
  }

  // Deduplicate exact cert fingerprints while preserving first-seen order
  const seenFp = new Set();
  const uniqueCerts = [];
  let duplicateCount = 0;
  for (const c of rawCerts) {
    if (seenFp.has(c.sha256FingerprintHex)) {
      duplicateCount += 1;
    } else {
      seenFp.add(c.sha256FingerprintHex);
      uniqueCerts.push(c);
    }
  }

  // Select Leaf Certificate
  let leafCert = null;
  if (preferredKeyMatchId) {
    leafCert = uniqueCerts.find((c) => c.spki.keyMatchId === preferredKeyMatchId && !c.basicConstraints.isCA) || null;
  }
  if (!leafCert) {
    const nonCaNonIssuers = uniqueCerts.filter(
      (candidate) =>
        !candidate.basicConstraints.isCA &&
        !uniqueCerts.some((other) => isCertIssuerOf(other, candidate))
    );
    leafCert = nonCaNonIssuers[0] || uniqueCerts.find((c) => !c.basicConstraints.isCA) || null;
  }

  const missingLeafCert = !leafCert;
  if (!leafCert) {
    leafCert = uniqueCerts[0];
  }

  // Walk upward from leaf -> intermediate(s) -> optional root
  const orderedChain = [leafCert];
  const visited = new Set([leafCert.sha256FingerprintHex]);
  let current = leafCert;

  while (!current.isSelfIssued) {
    const nextIssuer = uniqueCerts.find(
      (c) => !visited.has(c.sha256FingerprintHex) && isCertIssuerOf(current, c)
    );
    if (!nextIssuer) break;
    orderedChain.push(nextIssuer);
    visited.add(nextIssuer.sha256FingerprintHex);
    current = nextIssuer;
  }

  const orphanCerts = uniqueCerts.filter((c) => !visited.has(c.sha256FingerprintHex));
  const tailCert = orderedChain[orderedChain.length - 1];
  const hadBundledRootCa =
    orderedChain.length >= 2 && tailCert.isSelfIssued && tailCert.basicConstraints.isCA;

  const healedCerts =
    stripRoot && hadBundledRootCa ? orderedChain.slice(0, orderedChain.length - 1) : orderedChain.slice();

  const rawFpList = uniqueCerts.map((c) => c.sha256FingerprintHex);
  const orderedFpList = orderedChain.map((c) => c.sha256FingerprintHex);
  const wasLeafNotFirst = rawCerts[0].sha256FingerprintHex !== leafCert.sha256FingerprintHex;
  const wasOrderScrambled =
    orphanCerts.length === 0 && rawFpList.join(',') !== orderedFpList.join(',');

  const topReached = orderedChain[orderedChain.length - 1];
  const missingIntermediate =
    !missingLeafCert &&
    orderedChain.length === 1 &&
    !topReached.isSelfIssued;

  const healedFullchainPem = healedCerts.map((c) => c.normalizedPem).join('\n') + '\n';

  return {
    uniqueCerts,
    orderedChain,
    healedCerts,
    healedFullchainPem,
    leafCert,
    duplicateCount,
    orphanCerts,
    wasLeafNotFirst,
    wasOrderScrambled,
    hadBundledRootCa,
    missingIntermediate,
    missingLeafCert
  };
}

// ---------------------------------------------------------------------------
// 9. Complete Bundle Auditor & Server Config Snippet Generator
// ---------------------------------------------------------------------------

export function generateServerTlsSnippets({ leafCert, hostname, wechatPayMode = false }) {
  const domain = hostname || leafCert?.san?.dnsNames?.[0]?.replace(/^\*\./, 'api.') || leafCert?.subject?.CN || 'api.example.com';
  const serialHex = leafCert?.serialNumberHex || 'UNKNOWN_SERIAL';
  const spkiPin = leafCert?.spki?.spkiSha256Base64 || '';

  const nginxBlock = [
    `# Nginx TLS 1.2/1.3 Production Config (Leaf -> Intermediate Ordered Bundle)`,
    `server {`,
    `    listen 443 ssl http2;`,
    `    server_name ${domain};`,
    ``,
    `    # Use CertGuard healed fullchain.pem (Leaf FIRST, Intermediates next, Root stripped)`,
    `    ssl_certificate     /etc/nginx/ssl/${domain}.fullchain.pem;`,
    `    ssl_certificate_key /etc/nginx/ssl/${domain}.privkey.pem;`,
    ``,
    `    ssl_protocols TLSv1.2 TLSv1.3;`,
    `    ssl_prefer_server_ciphers off;`,
    `    ssl_session_timeout 1d;`,
    `    ssl_session_cache shared:MozSSL:10m;`,
    `}`
  ].join('\n');

  const caddyBlock = [
    `# Caddyfile Custom Certificate Deployment`,
    `${domain} {`,
    `    tls /etc/caddy/certs/${domain}.fullchain.pem /etc/caddy/certs/${domain}.privkey.pem`,
    `    reverse_proxy app_upstream:8080`,
    `}`
  ].join('\n');

  const paymentBlock = [
    `# Payment Gateway / WeChat Pay v3 Merchant Certificate Metadata`,
    `WECHATPAY_MCH_SERIAL_NO="${serialHex}"`,
    `CERT_SHA256_THUMBPRINT="${leafCert?.sha256FingerprintColon || ''}"`,
    `SPKI_PIN_SHA256_BASE64="${spkiPin}"`
  ].join('\n');

  return wechatPayMode
    ? `${paymentBlock}\n\n${nginxBlock}`
    : `${nginxBlock}\n\n${caddyBlock}\n\n${paymentBlock}`;
}

export function auditTlsBundle(options = {}) {
  const {
    certInput = '',
    keyInput = '',
    csrInput = '',
    hostname = '',
    stripRoot = true
  } = options;
  const now = options.now instanceof Date ? options.now : new Date();

  const findings = [];
  const rawCerts = [];
  let parsedKey = null;
  let parsedCsr = null;
  let encryptedKeyDetected = false;

  const pushFinding = (f) => findings.push(f);

  // Parse certInput blocks (may also contain embedded key/CSR in combined bundles)
  try {
    const certBlocks = extractPemBlocks(certInput);
    for (const blk of certBlocks) {
      if (blk.isEncryptedHeader) {
        encryptedKeyDetected = true;
        continue;
      }
      if (
        blk.label === 'CERTIFICATE' ||
        blk.label === 'TRUSTED CERTIFICATE' ||
        blk.label === 'X509 CERTIFICATE' ||
        blk.label === 'DER_BINARY' ||
        blk.label === 'DER_BASE64'
      ) {
        rawCerts.push(parseX509CertificateDer(blk.derBytes, { now }));
      } else if (blk.label.includes('CERTIFICATE REQUEST')) {
        if (!parsedCsr) parsedCsr = parsePkcs10CsrDer(blk.derBytes);
      } else if (blk.label.includes('KEY')) {
        if (!parsedKey) parsedKey = parsePrivateKeyOrSpkiDer(blk.derBytes, blk.label);
      }
    }
  } catch (err) {
    pushFinding({
      code: 'CERT_ASN1_PARSE_ERROR',
      severity: 'CRITICAL',
      titleZh: '证书 PEM / ASN.1 DER 解析失败',
      titleEn: 'Certificate PEM / ASN.1 DER Parse Error',
      detailZh: `无法解析输入的证书数据：${err.message}`,
      detailEn: `Failed to parse certificate input: ${err.message}`,
      remedyZh: '请检查证书是否被截断、缺失尾行或混入多余非 Base64 字符。',
      remedyEn: 'Verify the PEM block is complete and contains valid Base64 ASN.1 DER.'
    });
  }

  // Parse explicit keyInput
  if (keyInput && String(keyInput).trim().length > 0) {
    try {
      const keyBlocks = extractPemBlocks(keyInput);
      if (keyBlocks.length === 0) {
        throw new Error('No valid PEM or Base64 DER key block found');
      }
      for (const blk of keyBlocks) {
        if (blk.isEncryptedHeader) {
          encryptedKeyDetected = true;
        } else if (!parsedKey) {
          parsedKey = parsePrivateKeyOrSpkiDer(blk.derBytes, blk.label);
        }
      }
    } catch (err) {
      pushFinding({
        code: 'KEY_ASN1_PARSE_ERROR',
        severity: 'CRITICAL',
        titleZh: '私钥数据结构损坏或格式无法识别',
        titleEn: 'Private Key ASN.1 Parse Error',
        detailZh: `解析私钥时报错：${err.message}`,
        detailEn: `Failed to decode private key structure: ${err.message}`,
        remedyZh: '请确认输入为标准 PKCS#8、PKCS#1 RSA 或 SEC1 EC 格式的完整私钥文件。',
        remedyEn: 'Provide an uncorrupted PKCS#8, PKCS#1 RSA, or SEC1 EC private key.'
      });
    }
  }

  // Parse explicit csrInput
  if (csrInput && String(csrInput).trim().length > 0) {
    try {
      const csrBlocks = extractPemBlocks(csrInput);
      if (csrBlocks.length === 0) {
        throw new Error('No valid PKCS#10 CSR block found');
      }
      parsedCsr = parsePkcs10CsrDer(csrBlocks[0].derBytes);
    } catch (err) {
      pushFinding({
        code: 'CSR_ASN1_PARSE_ERROR',
        severity: 'HIGH',
        titleZh: 'CSR 证书签名请求解析失败',
        titleEn: 'PKCS#10 CSR Parse Error',
        detailZh: `无法解析 CSR 数据：${err.message}`,
        detailEn: `Failed to parse PKCS#10 CSR: ${err.message}`,
        remedyZh: '请粘贴完整的 PKCS#10 CSR 请求文本。',
        remedyEn: 'Paste a complete PKCS#10 Certificate Signing Request PEM block.'
      });
    }
  }

  if (encryptedKeyDetected) {
    pushFinding({
      code: 'ENCRYPTED_PRIVATE_KEY',
      severity: 'HIGH',
      titleZh: '检测到带口令加密的私钥（Nginx/网关无交互启动将卡死或失败）',
      titleEn: 'Passphrase-Encrypted Private Key Detected',
      detailZh: '当前私钥受口令加密保护，纯离线无口令模式不会强行解密；容器或 Nginx 后台重启若未配 ssl_password_file 会直接启动失败。',
      detailEn: 'The private key is passphrase-encrypted. Automated Nginx/Envoy/container restarts without ssl_password_file will fail.',
      remedyZh: '建议在本机终端用 openssl pkcs8 或 openssl rsa 解密为无口令权限 0600 的部署私钥后再核验。',
      remedyEn: 'Decrypt locally to a chmod 0600 unencrypted PKCS#8 key before automated server deployment.'
    });
  }

  if (rawCerts.length === 0 && findings.length === 0) {
    pushFinding({
      code: 'NO_CERTIFICATE_PROVIDED',
      severity: 'HIGH',
      titleZh: '尚未检测到有效的 X.509 证书块',
      titleEn: 'No X.509 Certificate Detected',
      detailZh: '请在左侧证书输入框粘贴至少一张 PEM 证书或完整的 fullchain.pem 证书链。',
      detailEn: 'Paste at least one PEM certificate or a fullchain.pem bundle to run auditing.',
      remedyZh: '可点击顶部 4 个真实线上故障案例一键载入体验。',
      remedyEn: 'Select one of the 4 built-in production specimens above or paste your PEM.'
    });
  }

  const chainAudit = auditAndOrderCertChain(rawCerts, {
    stripRoot,
    preferredKeyMatchId: parsedKey?.spki?.keyMatchId || parsedCsr?.spki?.keyMatchId || null
  });

  const leaf = chainAudit.leafCert;
  const isMerchantOrClientOnlyCert = Boolean(
    leaf &&
      !leaf.basicConstraints.isCA &&
      !leaf.hasSanExtension &&
      ((leaf.extendedKeyUsage.includes('clientAuth') && !leaf.extendedKeyUsage.includes('serverAuth')) ||
        leaf.subject.OU.includes('微信支付') ||
        leaf.issuer.O.includes('Tenpay'))
  );

  // Chain Topology Findings
  if (chainAudit.missingLeafCert && rawCerts.length > 0) {
    pushFinding({
      code: 'CHAIN_MISSING_LEAF_CERT',
      severity: 'CRITICAL',
      titleZh: '证书包内全是 CA 根/中间证书，漏掉了业务域名终端证书（Leaf）',
      titleEn: 'Missing End-Entity Leaf Certificate in Bundle',
      detailZh: '所有证书的 BasicConstraints 均为 CA:TRUE，没有任何一张是实际业务域名的服务器证书。',
      detailEn: 'Every certificate in the bundle has BasicConstraints CA:TRUE; the leaf server certificate is missing.',
      remedyZh: '请将签发给业务域名的服务器证书放在 fullchain.pem 第 1 段，其后紧跟中间 CA 证书。',
      remedyEn: 'Prepend your server leaf certificate at slot #1 before the Intermediate CA certificate(s).'
    });
  }

  if (chainAudit.wasLeafNotFirst && !chainAudit.missingLeafCert) {
    pushFinding({
      code: 'CHAIN_LEAF_NOT_FIRST',
      severity: 'CRITICAL',
      titleZh: 'fullchain.pem 顺序颠倒：第 1 张不是域名证书（触发 Nginx 私钥不匹配与安卓/接口断连）',
      titleEn: 'Inverted Chain Order: Leaf Certificate Is Not First in Bundle',
      detailZh: `当前第 1 段放成了「${rawCerts[0].subject.CN || rawCerts[0].subject.text}」，而真实域名证书「${leaf.subject.CN}」被压在后面。Nginx 启动校验第 1 张证书与私钥会直接报错 key values mismatch，且非浏览器客户端全部握手失败。`,
      detailEn: `Slot #1 contains "${rawCerts[0].subject.CN || rawCerts[0].subject.text}" instead of leaf "${leaf.subject.CN}". Nginx SSL_CTX_check_private_key and RFC 8446 TLS handshakes require the leaf certificate first.`,
      remedyZh: '已在下方「自动重排修复版 fullchain.pem」中按「域名证书 → 中间 CA」严格排正，一键复制替换即可恢复。',
      remedyEn: 'Copy the auto-healed fullchain.pem below (reordered strictly as Leaf -> Intermediate CA).'
    });
  } else if (chainAudit.wasOrderScrambled) {
    pushFinding({
      code: 'CHAIN_ORDER_INVERTED',
      severity: 'HIGH',
      titleZh: '中间 CA 证书层级顺序颠倒（电脑 Chrome 正常，但安卓 / curl / Node / 微信回调必挂）',
      titleEn: 'Intermediate CA Chain Out of Order (Fails curl / Node.js / Android / Webhooks)',
      detailZh: '域名证书虽在第 1 位，但后续中间 CA 签发顺序颠倒。桌面浏览器靠 AIA 自动补全掩盖了故障，而小程序后端、curl、Node.js 与安卓客户端会直接报 unable to get local issuer certificate。',
      detailEn: 'Desktop browsers mask this via AIA fetching, whereas curl, Node.js, Go, Android, and payment webhooks fail with unable to get local issuer certificate.',
      remedyZh: '请直接使用下方按 AKI → SKI 签发拓扑自动排正的 fullchain.pem。',
      remedyEn: 'Replace your bundle with the AKI -> SKI topologically sorted fullchain.pem below.'
    });
  }

  if (chainAudit.orphanCerts.length > 0) {
    pushFinding({
      code: 'CHAIN_BROKEN_LINK',
      severity: 'CRITICAL',
      titleZh: `证书链断裂：发现 ${chainAudit.orphanCerts.length} 张无法衔接签发关系的孤立证书`,
      titleEn: `Broken Chain Link: ${chainAudit.orphanCerts.length} Unrelated / Disconnected Certificate(s)`,
      detailZh: `孤立证书「${chainAudit.orphanCerts.map((c) => c.subject.CN || c.subject.text).join('、')}」的 Subject/SKI 与当前域名证书链完全不匹配，疑似误拼了旧CA或其他域名的中间证书。`,
      detailEn: `Certificate(s) [${chainAudit.orphanCerts.map((c) => c.subject.CN || c.subject.text).join(', ')}] do not link to the leaf chain via Issuer/AKI -> Subject/SKI.`,
      remedyZh: '请核对证书商下载包中的正确中间 CA（核对下方 AKI 与中间证书 SKI 是否一致）。',
      remedyEn: 'Bundle the exact Intermediate CA whose SubjectKeyIdentifier (SKI) matches the leaf AuthorityKeyIdentifier (AKI).'
    });
  }

  if (chainAudit.missingIntermediate && !isMerchantOrClientOnlyCert) {
    pushFinding({
      code: 'CHAIN_MISSING_INTERMEDIATE',
      severity: 'HIGH',
      titleZh: '仅部署了单张域名证书，缺失中间 CA 证书链（非完整 fullchain）',
      titleEn: 'Incomplete Chain: Missing Intermediate CA Certificate',
      detailZh: `当前仅包含单张证书「${leaf.subject.CN}」（签发者：${leaf.issuer.CN || leaf.issuer.O}），未附带中间 CA。电脑浏览器常因本地缓存不报错，但新设备安卓、小程序服务端、curl 与第三方支付异步通知将握手失败！`,
      detailEn: `Only single leaf cert "${leaf.subject.CN}" (Issuer: ${leaf.issuer.CN || leaf.issuer.O}) is present. Clients without AIA fetching (curl, Node.js, Android, payment webhooks) will fail TLS verification.`,
      remedyZh: '请将证书商提供的中间 CA（Intermediate CA）拼接在域名证书下方组成完整 fullchain.pem。',
      remedyEn: 'Append your CA-provided Intermediate certificate immediately after the leaf certificate.'
    });
  }

  if (chainAudit.hadBundledRootCa) {
    pushFinding({
      code: 'CHAIN_CONTAINS_ROOT_CA',
      severity: 'LOW',
      titleZh: 'fullchain.pem 末尾混入了自签名根证书（Root CA），建议精简剔除',
      titleEn: 'Extraneous Self-Signed Root CA Bundled in fullchain.pem',
      detailZh: '客户端只信任系统内置根证书库，随握手下发自签名 Root CA 不会增加信任，反而每次握手多浪费约 1.3 KB 流量并拖慢首包 RTT。',
      detailEn: 'TLS peers only trust roots in their local trust store; sending a self-signed Root CA wastes ~1.3 KB per handshake.',
      remedyZh: '下方自动生成的修复版 fullchain.pem 已自动剥离末尾自签名根证书，仅保留「域名证书 + 中间 CA」。',
      remedyEn: 'The healed fullchain.pem below automatically strips the redundant self-signed Root CA.'
    });
  }

  if (chainAudit.duplicateCount > 0) {
    pushFinding({
      code: 'DUPLICATE_CERT_IN_BUNDLE',
      severity: 'LOW',
      titleZh: `检测到 ${chainAudit.duplicateCount} 张重复粘贴的相同证书`,
      titleEn: `${chainAudit.duplicateCount} Duplicate Certificate(s) Detected in Bundle`,
      detailZh: '同一张证书在 PEM 文件中重复出现了多次，增大了 TLS 握手证书报文体积。',
      detailEn: 'Identical X.509 certificates were pasted multiple times, inflating TLS handshake size.',
      remedyZh: '修复版 fullchain.pem 已自动去重。',
      remedyEn: 'Duplicates have been removed in the healed fullchain.pem.'
    });
  }

  // Key & CSR Mathematical SPKI Match
  let keyParity = {
    keyProvided: Boolean(parsedKey),
    csrProvided: Boolean(parsedCsr),
    certKeyMatched: null,
    csrKeyMatched: null,
    certCsrMatched: null,
    rawFirstCertMatchedKey: null
  };

  if (parsedKey && !parsedKey.internalConsistent) {
    pushFinding({
      code: 'PRIVATE_KEY_INTERNAL_INCONSISTENT',
      severity: 'CRITICAL',
      titleZh: '私钥内部数学参数损坏（公私钥分量自检不成立）',
      titleEn: 'Corrupted Private Key: Mathematical Self-Check Failed',
      detailZh: '私钥 ASN.1 虽能解码，但内部模数/指数或椭圆曲线点不满足密码学恒等式，文件可能被意外修改或截断。',
      detailEn: 'The private key ASN.1 decoded, but its internal RSA/EC parameters failed cryptographic consistency verification.',
      remedyZh: '请重新从安全的密钥生成源导出原始私钥文件。',
      remedyEn: 'Re-export the original uncorrupted private key or generate a fresh key pair.'
    });
  }

  if (parsedKey && leaf) {
    const matchedLeaf = parsedKey.spki.keyMatchId === leaf.spki.keyMatchId;
    const matchedRawFirst = rawCerts[0] ? parsedKey.spki.keyMatchId === rawCerts[0].spki.keyMatchId : false;
    keyParity.certKeyMatched = matchedLeaf;
    keyParity.rawFirstCertMatchedKey = matchedRawFirst;

    if (!matchedLeaf) {
      pushFinding({
        code: 'KEY_CERT_MISMATCH',
        severity: 'CRITICAL',
        titleZh: '致命阻断：证书与私钥不匹配（SSL_CTX_check_private_key: key values mismatch）',
        titleEn: 'CRITICAL: Certificate & Private Key SPKI Mismatch (key values mismatch)',
        detailZh: `域名证书公钥指纹（${leaf.spki.keyType} ${leaf.spki.bitLength} bit · SHA256=${leaf.spki.spkiSha256Base64.slice(0, 16)}...）与所传私钥推导出的公钥指纹（${parsedKey.spki.keyType} ${parsedKey.spki.bitLength} bit · SHA256=${parsedKey.spki.spkiSha256Base64.slice(0, 16)}...）完全不同！常见于续期重签证书时生成了新私钥，线上却还挂着去年的旧 privkey.pem。`,
        detailEn: `Leaf certificate SPKI (${leaf.spki.keyType}-${leaf.spki.bitLength}, pin=${leaf.spki.spkiSha256Base64.slice(0, 16)}...) does NOT match private key SPKI (${parsedKey.spki.keyType}-${parsedKey.spki.bitLength}, pin=${parsedKey.spki.spkiSha256Base64.slice(0, 16)}...).`,
        remedyZh: '请找到签发本张新证书 CSR 时同步生成的那份新私钥，或用当前私钥重新生成 CSR 提交重签。',
        remedyEn: 'Deploy the exact private key generated alongside this certificate renewal CSR, or re-key the certificate.'
      });
    }
  }

  if (parsedCsr && parsedKey) {
    keyParity.csrKeyMatched = parsedCsr.spki.keyMatchId === parsedKey.spki.keyMatchId;
    if (!keyParity.csrKeyMatched) {
      pushFinding({
        code: 'CSR_KEY_MISMATCH',
        severity: 'CRITICAL',
        titleZh: 'CSR 请求文件与当前私钥不配对',
        titleEn: 'PKCS#10 CSR Does Not Match Private Key',
        detailZh: `CSR 内嵌公钥指纹（${parsedCsr.spki.spkiSha256Base64.slice(0, 16)}...）与当前私钥公钥指纹（${parsedKey.spki.spkiSha256Base64.slice(0, 16)}...）不一致，用该 CSR 签出的证书将无法与本私钥配对！`,
        detailEn: `CSR SPKI (${parsedCsr.spki.spkiSha256Base64.slice(0, 16)}...) does not match the provided private key (${parsedKey.spki.spkiSha256Base64.slice(0, 16)}...).`,
        remedyZh: '请使用当前私钥重新生成 CSR，切勿提交错配的旧 CSR。',
        remedyEn: 'Regenerate the CSR from this exact private key before submitting to your CA.'
      });
    }
  }

  if (parsedCsr && leaf) {
    keyParity.certCsrMatched = parsedCsr.spki.keyMatchId === leaf.spki.keyMatchId;
    if (!keyParity.certCsrMatched) {
      pushFinding({
        code: 'CERT_CSR_MISMATCH',
        severity: 'HIGH',
        titleZh: '已签发证书与所传 CSR 公钥不一致',
        titleEn: 'Certificate Public Key Does Not Match CSR',
        detailZh: '当前证书并非由这份 CSR 签发（两者 SubjectPublicKeyInfo 不一致）。',
        detailEn: 'The certificate SubjectPublicKeyInfo differs from the provided PKCS#10 CSR.',
        remedyZh: '请确认下载的是最新一次重签订单签发的证书包。',
        remedyEn: 'Verify you downloaded the certificate bundle issued from this specific CSR order.'
      });
    }
  }

  // Hostname SAN & Wildcard Trap Checks
  let sanVerdict = { checked: false, matched: true, matchedPattern: null, reasonCode: null };
  if (leaf && hostname && String(hostname).trim()) {
    sanVerdict = matchHostnameSan(hostname, leaf);
    if (!sanVerdict.matched) {
      if (sanVerdict.reasonCode === 'WILDCARD_APEX_TRAP') {
        pushFinding({
          code: 'WILDCARD_APEX_TRAP',
          severity: 'CRITICAL',
          titleZh: `通配符漏配裸域名陷阱：${sanVerdict.trapPattern} 不覆盖根域名 ${sanVerdict.cleanHost}`,
          titleEn: `Wildcard Apex Trap: ${sanVerdict.trapPattern} Does NOT Cover Bare Apex ${sanVerdict.cleanHost}`,
          detailZh: `按 RFC 6125 规范，通配符证书「${sanVerdict.trapPattern}」仅匹配单层子域（如 www.${sanVerdict.cleanHost}），绝不覆盖不带前缀的裸域名「${sanVerdict.cleanHost}」！用户直接访问裸域名将弹出 ERR_CERT_COMMON_NAME_INVALID 红屏拦截。`,
          detailEn: `Per RFC 6125, "${sanVerdict.trapPattern}" matches single-label subdomains only and does NOT cover bare apex "${sanVerdict.cleanHost}" (triggers ERR_CERT_COMMON_NAME_INVALID).`,
          remedyZh: `重签证书时必须在 SAN（使用者可选名称）中同时勾选包含「${sanVerdict.trapPattern}」和裸域名「${sanVerdict.cleanHost}」两条记录！`,
          remedyEn: `Re-issue the certificate with BOTH "DNS:${sanVerdict.trapPattern}" AND "DNS:${sanVerdict.cleanHost}" in SubjectAltName.`
        });
      } else if (sanVerdict.reasonCode === 'WILDCARD_MULTILEVEL_TRAP') {
        pushFinding({
          code: 'WILDCARD_MULTILEVEL_TRAP',
          severity: 'CRITICAL',
          titleZh: `多级子域越界陷阱：${sanVerdict.trapPattern} 不覆盖多级子域 ${sanVerdict.cleanHost}`,
          titleEn: `Multi-Level Subdomain Wildcard Trap: ${sanVerdict.trapPattern} Rejects ${sanVerdict.cleanHost}`,
          detailZh: `RFC 6125 严禁通配符「*」跨越点号匹配多级子域！证书仅含「${sanVerdict.trapPattern}」，访问二级子域「${sanVerdict.cleanHost}」将 100% 触发 TLS 域名校验失败。`,
          detailEn: `RFC 6125 §6.4.3 forbids "*" from matching dots across multiple subdomain levels; "${sanVerdict.trapPattern}" fails for "${sanVerdict.cleanHost}".`,
          remedyZh: `请单独申请覆盖「*.${sanVerdict.cleanHost.split('.').slice(1).join('.')}」或精确包含「${sanVerdict.cleanHost}」的 SAN 证书。`,
          remedyEn: `Add explicit SAN "DNS:${sanVerdict.cleanHost}" or wildcard "DNS:*.${sanVerdict.cleanHost.split('.').slice(1).join('.')}" to the certificate.`
        });
      } else if (sanVerdict.reasonCode === 'MISSING_SAN_EXTENSION') {
        pushFinding({
          code: 'MISSING_SAN_EXTENSION',
          severity: 'CRITICAL',
          titleZh: '证书缺失 SubjectAltName（SAN）扩展，现代浏览器一律拒认纯 CN 证书',
          titleEn: 'Missing SubjectAltName (SAN) Extension (Rejected by Modern Browsers)',
          detailZh: '自 Chrome 58 / iOS 13 起，所有 TLS 客户端完全忽略 Subject CN 字段，无 SAN 扩展的内网或自签证书将直接报错 ERR_CERT_COMMON_NAME_INVALID。',
          detailEn: 'Modern TLS stacks (Chrome, Safari, Go 1.15+, Rustls) ignore Subject CN completely and reject certificates lacking SubjectAltName.',
          remedyZh: `重签证书时请务必通过 -addext "subjectAltName=DNS:${sanVerdict.cleanHost}" 写入 SAN 扩展。`,
          remedyEn: `Re-generate with -addext "subjectAltName=DNS:${sanVerdict.cleanHost}".`
        });
      } else if (sanVerdict.reasonCode === 'IP_IN_DNS_SAN_TRAP' || sanVerdict.reasonCode === 'IP_SAN_MISMATCH') {
        pushFinding({
          code: sanVerdict.reasonCode,
          severity: 'CRITICAL',
          titleZh: `IP 直连 SAN 类型错误或未覆盖：${sanVerdict.cleanHost}`,
          titleEn: `IP Address SAN Mismatch for ${sanVerdict.cleanHost}`,
          detailZh:
            sanVerdict.reasonCode === 'IP_IN_DNS_SAN_TRAP'
              ? `IP 地址「${sanVerdict.cleanHost}」被错误写进了 DNS 类型 SAN 而非 IP Address（[7]）类型，标准 TLS 客户端会直接拒绝！`
              : `证书 IP SAN 列表未包含目标地址「${sanVerdict.cleanHost}」。`,
          detailEn:
            sanVerdict.reasonCode === 'IP_IN_DNS_SAN_TRAP'
              ? `IP literal "${sanVerdict.cleanHost}" was encoded as dNSName [2] instead of iPAddress [7] in SubjectAltName.`
              : `Certificate iPAddress SAN entries do not include "${sanVerdict.cleanHost}".`,
          remedyZh: `签发 IP 证书时须使用 IP:${sanVerdict.cleanHost}（ASN.1 GeneralName iPAddress [7]），不能写成 DNS:${sanVerdict.cleanHost}。`,
          remedyEn: `Encode IP SANs using "subjectAltName=IP:${sanVerdict.cleanHost}" (GeneralName tag [7]).`
        });
      } else {
        pushFinding({
          code: 'HOSTNAME_SAN_MISMATCH',
          severity: 'CRITICAL',
          titleZh: `目标域名不在证书 SAN 授权清单内：${sanVerdict.cleanHost}`,
          titleEn: `Target Hostname Not Covered by Certificate SANs: ${sanVerdict.cleanHost}`,
          detailZh: `当前证书仅授权「${[...(leaf.san.dnsNames || []), ...(leaf.san.ipAddresses || [])].join(', ') || leaf.subject.CN}」，不包含「${sanVerdict.cleanHost}」。`,
          detailEn: `Certificate SANs [${[...(leaf.san.dnsNames || []), ...(leaf.san.ipAddresses || [])].join(', ')}] do not match "${sanVerdict.cleanHost}".`,
          remedyZh: `请确认是否拿错了其他业务线的证书，或在重签时把 ${sanVerdict.cleanHost} 加入 SAN。`,
          remedyEn: `Verify you selected the right certificate or add "DNS:${sanVerdict.cleanHost}" to SubjectAltName.`
        });
      }
    }
  }

  // Expiry & Cryptographic Strength across EVERY certificate in the ordered chain
  for (const cert of chainAudit.uniqueCerts) {
    const label = cert === leaf ? `域名证书 (${cert.subject.CN || 'Leaf'})` : `CA 证书 (${cert.subject.CN || 'CA'})`;
    const labelEn = cert === leaf ? `Leaf (${cert.subject.CN || 'Leaf'})` : `CA (${cert.subject.CN || 'CA'})`;

    if (cert.isExpired) {
      pushFinding({
        code: 'CERT_EXPIRED',
        severity: 'CRITICAL',
        titleZh: `${label} 已过期 ${Math.abs(cert.daysRemaining)} 天`,
        titleEn: `${labelEn} Expired ${Math.abs(cert.daysRemaining)} Day(s) Ago`,
        detailZh: `到期时间（notAfter）：${cert.notAfter}。哪怕业务证书未过期，只要链上任意中间 CA 过期也会导致全站断连！`,
        detailEn: `Expired at ${cert.notAfter}. Any expired certificate in the chain immediately breaks TLS handshakes.`,
        remedyZh: '请立即续签并热重载网关（nginx -s reload）。',
        remedyEn: 'Renew the certificate chain immediately and reload your TLS proxy.'
      });
    } else if (cert.isNotYetValid) {
      pushFinding({
        code: 'CERT_NOT_YET_VALID',
        severity: 'CRITICAL',
        titleZh: `${label} 尚未到达生效时间（notBefore 超前）`,
        titleEn: `${labelEn} Is Not Yet Valid (Future notBefore)`,
        detailZh: `生效时间（notBefore）：${cert.notBefore}，请检查服务器 NTP 系统时钟是否回拨或滞后。`,
        detailEn: `Certificate notBefore is ${cert.notBefore}; verify host NTP clock synchronization.`,
        remedyZh: '校准服务器 NTP 时间或等待证书到达生效窗口后再切换。',
        remedyEn: 'Sync system clock via NTP or wait until notBefore.'
      });
    } else if (cert.daysRemaining <= 30) {
      pushFinding({
        code: 'CERT_EXPIRING_SOON',
        severity: cert.daysRemaining <= 7 ? 'HIGH' : 'MEDIUM',
        titleZh: `${label} 仅剩 ${cert.daysRemaining} 天即将到期`,
        titleEn: `${labelEn} Expires in ${cert.daysRemaining} Day(s)`,
        detailZh: `到期时间：${cert.notAfter}，剩余不足 ${cert.daysRemaining} 天，请尽快排期更换以防凌晨过期引发全站停服。`,
        detailEn: `Expires at ${cert.notAfter} (${cert.daysRemaining} days remaining).`,
        remedyZh: '建议提前 15~30 天完成自动续签（ACME）或商户平台新证书平滑灰度替换。',
        remedyEn: 'Rotate certificates at least 15-30 days prior to notAfter.'
      });
    }

    if (cert.signatureWeak && !cert.isSelfIssued) {
      pushFinding({
        code: 'WEAK_SIGNATURE_ALG',
        severity: 'CRITICAL',
        titleZh: `${label} 使用已淘汰的弱哈希签名算法（${cert.signatureAlgorithm}）`,
        titleEn: `${labelEn} Uses Deprecated Weak Signature (${cert.signatureAlgorithm})`,
        detailZh: '现代浏览器、OpenSSL 3 默认策略及支付机构安全规范均已禁止非根证书使用 SHA-1 或 MD5 签名。',
        detailEn: 'OpenSSL 3 SECLEVEL=2, modern browsers, and PCI-DSS reject SHA-1 / MD5 signatures on leaf and intermediate certificates.',
        remedyZh: '请使用 SHA-256 / SHA-384（RSA 或 ECDSA）重新签发证书。',
        remedyEn: 'Re-issue signed with SHA-256 or SHA-384.'
      });
    }

    if (cert.spki.keyType === 'RSA' && cert.spki.bitLength < 2048) {
      pushFinding({
        code: 'WEAK_PUBLIC_KEY_SIZE',
        severity: 'CRITICAL',
        titleZh: `${label} RSA 密钥长度仅 ${cert.spki.bitLength} bit（低于 2048 bit 安全底线）`,
        titleEn: `${labelEn} Weak RSA Key Length (${cert.spki.bitLength}-bit < 2048-bit)`,
        detailZh: `RSA ${cert.spki.bitLength} bit 已不具备抗分解安全性，OpenSSL 3 与主流客户端默认拒绝握手。`,
        detailEn: `RSA ${cert.spki.bitLength}-bit keys fail OpenSSL 3 default security level and CABF baseline requirements.`,
        remedyZh: '请升级为 RSA 2048/4096 bit 或 ECDSA P-256 密钥。',
        remedyEn: 'Upgrade to RSA-2048+ or ECDSA P-256.'
      });
    }
  }

  if (leaf && !leaf.isSelfIssued && leaf.validityDaysTotal > 398 && !leaf.basicConstraints.isCA && !isMerchantOrClientOnlyCert) {
    pushFinding({
      code: 'VALIDITY_EXCEEDS_398_DAYS',
      severity: 'MEDIUM',
      titleZh: `终端证书有效期长达 ${leaf.validityDaysTotal} 天（超过浏览器公网 398 天上限）`,
      titleEn: `Leaf Validity Span (${leaf.validityDaysTotal} Days) Exceeds Public Browser 398-Day Limit`,
      detailZh: 'Apple Safari、Chrome 与 Mozilla 对公网 CA 签发的 TLS 证书强制要求最长不超过 398 天（商户 API 专用客户端证书或私有根证书除外）。',
      detailEn: 'Public WebPKI browsers reject TLS server certificates with validity > 398 days (private PKI / mTLS API client certs are exempt).',
      remedyZh: '若用于公网 HTTPS 网站，请重签有效期 <= 397 天的服务器证书；若为微信支付等商户 API 私钥证书可忽略此项。',
      remedyEn: 'Keep public HTTPS server certificate validity <= 397 days.'
    });
  }

  // Tally counts & compute deterministic score
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }

  let safetyScore = 100;
  safetyScore -= counts.CRITICAL * 40;
  safetyScore -= counts.HIGH * 22;
  safetyScore -= counts.MEDIUM * 10;
  safetyScore -= counts.LOW * 4;
  safetyScore = Math.max(0, Math.min(100, safetyScore));

  let status = 'PASS';
  if (counts.CRITICAL > 0 || counts.HIGH > 0) {
    status = 'BLOCKED';
  } else if (counts.MEDIUM > 0 || counts.LOW > 0) {
    status = 'WARN';
  }

  const isMerchantCertLikely = Boolean(
    leaf &&
      !leaf.hasSanExtension &&
      (leaf.subject.O.includes('商户') ||
        leaf.issuer.CN.includes('Pay') ||
        leaf.issuer.O.includes('Tenpay') ||
        leaf.subject.serialNumber)
  );

  const serverSnippets = leaf
    ? generateServerTlsSnippets({ leafCert: leaf, hostname, wechatPayMode: isMerchantCertLikely })
    : '';

  return {
    status,
    safetyScore,
    counts,
    totalFindings: findings.length,
    findings,
    leafCert: leaf,
    parsedKey: parsedKey
      ? {
          containerFormat: parsedKey.containerFormat,
          internalConsistent: parsedKey.internalConsistent,
          spki: parsedKey.spki
        }
      : null,
    parsedCsr,
    keyParity,
    sanVerdict,
    chain: {
      inputCertCount: rawCerts.length,
      uniqueCertCount: chainAudit.uniqueCerts.length,
      duplicateCount: chainAudit.duplicateCount,
      wasLeafNotFirst: chainAudit.wasLeafNotFirst,
      wasOrderScrambled: chainAudit.wasOrderScrambled,
      hadBundledRootCa: chainAudit.hadBundledRootCa,
      missingIntermediate: chainAudit.missingIntermediate,
      missingLeafCert: chainAudit.missingLeafCert,
      orphanCount: chainAudit.orphanCerts.length,
      orderedChain: chainAudit.orderedChain,
      healedCerts: chainAudit.healedCerts,
      healedFullchainPem: chainAudit.healedFullchainPem
    },
    merchantMetadata: leaf
      ? {
          serialNumberHex: leaf.serialNumberHex,
          serialNumberColon: leaf.serialNumberColon,
          sha256ThumbprintColon: leaf.sha256FingerprintColon,
          sha256ThumbprintHex: leaf.sha256FingerprintHex,
          sha1ThumbprintColon: leaf.sha1FingerprintColon,
          spkiPinSha256Base64: leaf.spki.spkiSha256Base64,
          spkiPinSha256Hex: leaf.spki.spkiSha256Hex,
          subjectDn: leaf.subject.text,
          issuerDn: leaf.issuer.text,
          notBefore: leaf.notBefore,
          notAfter: leaf.notAfter,
          daysRemaining: leaf.daysRemaining
        }
      : null,
    serverSnippets
  };
}

