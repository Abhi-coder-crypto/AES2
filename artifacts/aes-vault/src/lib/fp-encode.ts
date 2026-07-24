// Format-Preserving Encoding Layer
// Sits on top of AES output: shifts each character within its alphabet
// using xorshift128+ seeded from the AES key.

export type FpEncodeMode = "alphanumeric" | "type-preserving";

// 62-character unified alphanumeric pool
const ALPHANUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

// xorshift128+ PRNG — two 32-bit integers as state
function makeXorShift128(seed0: number, seed1: number) {
  let s0 = (seed0 || 0xdeadbeef) >>> 0;
  let s1 = (seed1 || 0xcafebabe) >>> 0;

  return function nextByte(): number {
    let t = s0;
    const s = s1;
    s0 = s;
    t ^= (t << 23) >>> 0;
    t ^= t >>> 17;
    t ^= s;
    t ^= s >>> 26;
    s1 = t >>> 0;
    const val = ((s0 + s1) >>> 0) & 0xff;
    return val === 0 ? 1 : val; // never 0 — guarantees every char shifts
  };
}

// Derive two 32-bit seeds from whatever key format the user entered
function seedFromKey(key: string, keyFormat: string): [number, number] {
  let hex: string;

  if (keyFormat === "hex") {
    hex = key.replace(/\s/g, "");
  } else if (keyFormat === "base64") {
    try {
      const bin = atob(key);
      hex = Array.from(bin)
        .map((c) => c.charCodeAt(0).toString(16).padStart(2, "0"))
        .join("");
    } catch {
      hex = "deadbeefcafebabe";
    }
  } else {
    // plaintext
    const bytes = new TextEncoder().encode(key);
    hex = Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  const padded = hex.padEnd(16, "0");
  const s0 = parseInt(padded.slice(0, 8), 16);
  const s1 = parseInt(padded.slice(8, 16), 16);
  return [s0, s1];
}

function shiftChar(
  char: string,
  k: number,
  forward: boolean,
  mode: FpEncodeMode
): string {
  const code = char.charCodeAt(0);

  if (mode === "alphanumeric") {
    const pos = ALPHANUM.indexOf(char);
    if (pos === -1) return char; // symbol — unchanged
    const shift = 1 + (k % 61);
    const newPos = forward
      ? (pos + shift) % 62
      : ((pos - shift) % 62 + 62) % 62;
    return ALPHANUM[newPos];
  }

  // type-preserving
  if (code >= 48 && code <= 57) {
    // digit 0–9
    const shift = 1 + (k % 9);
    const pos = code - 48;
    const newPos = forward
      ? (pos + shift) % 10
      : ((pos - shift) % 10 + 10) % 10;
    return String.fromCharCode(48 + newPos);
  }
  if (code >= 65 && code <= 90) {
    // uppercase A–Z
    const shift = 1 + (k % 25);
    const pos = code - 65;
    const newPos = forward
      ? (pos + shift) % 26
      : ((pos - shift) % 26 + 26) % 26;
    return String.fromCharCode(65 + newPos);
  }
  if (code >= 97 && code <= 122) {
    // lowercase a–z
    const shift = 1 + (k % 25);
    const pos = code - 97;
    const newPos = forward
      ? (pos + shift) % 26
      : ((pos - shift) % 26 + 26) % 26;
    return String.fromCharCode(97 + newPos);
  }

  return char; // symbol / +  / = / space — unchanged
}

export function fpEncode(
  text: string,
  key: string,
  keyFormat: string,
  mode: FpEncodeMode
): string {
  const [s0, s1] = seedFromKey(key, keyFormat);
  const nextByte = makeXorShift128(s0, s1);
  return [...text].map((char) => shiftChar(char, nextByte(), true, mode)).join("");
}

export function fpDecode(
  text: string,
  key: string,
  keyFormat: string,
  mode: FpEncodeMode
): string {
  const [s0, s1] = seedFromKey(key, keyFormat);
  const nextByte = makeXorShift128(s0, s1);
  return [...text].map((char) => shiftChar(char, nextByte(), false, mode)).join("");
}
