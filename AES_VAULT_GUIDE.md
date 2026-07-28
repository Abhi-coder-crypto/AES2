# AIRAVATA AES Vault — How It Works

A complete step-by-step guide to encryption, decryption, and Format-Preserving Encoding (FPE).

---

## The Full Picture

There are **two separate systems** stacked on top of each other:

```
Your text  →  [AES Encryption]  →  [FPE Layer]  →  Final output
Your text  ←  [AES Decryption]  ←  [FPE Layer]  ←  Paste input
```

- **AES** runs on the **server** (Node.js crypto module)
- **FPE** runs entirely in the **browser** — no server involved

---

## ENCRYPTION — Step by Step

### Step 1 — Fill in the form

| Field | Example value |
|---|---|
| Plain Text | `abhi` |
| Secret Key | `0024a5b0378f7c7571ae449a69ab2327ac10fff98c1` (hex, 256-bit) |
| Cipher Mode | GCM |
| IV | `bc948746ac70bfc1cebcc2ba` (hex) |
| Output Format | BASE64 |
| FPE | ON — Alphanumeric |

---

### Step 2 — Browser sends plaintext to the API

The frontend calls `POST /api/crypto/encrypt`. **FPE is NOT sent to the server** — the server knows nothing about it.

```json
{
  "plaintext": "abhi",
  "key": "0024a5b0378f7c...",
  "keyFormat": "hex",
  "mode": "GCM",
  "iv": "bc948746ac70bfc1cebcc2ba",
  "ivFormat": "hex",
  "keySize": 256,
  "tagLength": 128,
  "outputFormat": "base64"
}
```

---

### Step 3 — Server does pure AES-256-GCM

```
key bytes  = decode "0024a5b0..." as hex → 32 bytes
iv bytes   = decode "bc948746..." as hex → 12 bytes

cipher = AES-256-GCM(key, iv)
encrypted = cipher.update("abhi") + cipher.final()
tag       = cipher.getAuthTag()
```

Server response (Base64 encoded):

```json
{
  "ciphertext": "Nuzohg==",
  "tag": "VrBnyEwS+9tZo8VqcUaclQ==",
  "outputFormat": "base64"
}
```

`Nuzohg==` is the raw AES output. Nothing FPE yet.

---

### Step 4 — Browser applies FPE to the ciphertext

This all happens in `fp-encode.ts` in the browser.

#### 4a. Seed the PRNG from the key

```
key hex = "0024a5b0378f7c7571..."
s0 = parseInt("0024a5b0", 16)
s1 = parseInt("378f7c75", 16)
→ xorshift128+ PRNG is initialised
```

#### 4b. Shift each character of `"Nuzohg=="`

For every character, pull one byte `k` from the PRNG, then shift the character forward within its alphabet:

```
'N' → pos 23 in ALPHANUM pool, shift = 1 + (k % 61) → becomes 'g'
'u' → next k → becomes 'n'
'z' → next k → becomes '0'
'o' → next k → becomes 'z'
'h' → next k → becomes 'k'
'g' → next k → becomes '3'
'=' → NOT in pool → unchanged
'=' → NOT in pool → unchanged
```

Result: `"Nuzohg=="` → **`"gn0zk3=="`**

#### 4c. Auth tag is never touched

`VrBnyEwS+9tZo8VqcUaclQ==` stays raw. The app keeps it separate.

#### 4d. The Breakdown section shows all three layers

| Field | Value |
|---|---|
| **FP Encoded** (what you share) | `gn0zk3==` |
| **Auth Tag** (paste raw into decrypt) | `VrBnyEwS+9tZo8VqcUaclQ==` |
| **Raw Ciphertext** (before FPE) | `Nuzohg==` |

---

## DECRYPTION — Step by Step

### Step 1 — Paste the FPE-encoded output

Paste `gn0zk3==` into the Ciphertext field, `VrBnyEwS+9tZo8VqcUaclQ==` into GCM Auth Tag, same key and IV as used during encryption.

---

### Step 2 — Browser reverses FPE first

Same PRNG, same seed from the same key, but `forward = false`:

```
'g' → pull same k → shift BACKWARD → (pos - shift + 62) % 62 → 'N'
'n' → backward → 'u'
'0' → backward → 'z'
'z' → backward → 'o'
...
```

`"gn0zk3=="` → back to `"Nuzohg=="` ✓

Auth tag is passed through as-is.

---

### Step 3 — Browser sends the restored ciphertext to the API

```json
{
  "ciphertext": "Nuzohg==",
  "tag": "VrBnyEwS+9tZo8VqcUaclQ==",
  "key": "0024a5b0378f7c...",
  "iv": "bc948746ac70bfc1cebcc2ba",
  "mode": "GCM",
  "outputFormat": "plaintext"
}
```

---

### Step 4 — Server decrypts with AES-256-GCM

```
decipher = AES-256-GCM(key, iv)
decipher.setAuthTag(VrBnyEwS+... decoded)   ← GCM verifies this FIRST
plaintext = decipher.update(Nuzohg== decoded) + decipher.final()
→ "abhi"
```

> If the auth tag doesn't match (wrong key, wrong IV, tampered ciphertext), the server throws **"Authentication failed: GCM tag mismatch"** before returning anything.

---

### Step 5 — Read the output

| Output Format selected | What you see |
|---|---|
| **PLAINTEXT** | `abhi` |
| **BASE64** | `YWJoaQ==` ← this is just base64 of `abhi` |

---

## Format-Preserving Encoding — Deep Dive

### What FPE actually is

FPE is a **post-processing layer** on top of AES output. It scrambles the Base64/Hex characters of the ciphertext while keeping them looking like valid Base64/Hex — so the output still looks like a normal ciphertext string, just with different characters.

### The PRNG: xorshift128+

```typescript
function makeXorShift128(seed0: number, seed1: number) {
  let s0 = seed0, s1 = seed1;
  return function nextByte(): number {
    let t = s0;
    t ^= (t << 23) >>> 0;
    t ^= t >>> 17;
    t ^= s1 ^ (s1 >>> 26);
    s1 = t >>> 0;
    return ((s0 + s1) >>> 0) & 0xff;
  };
}
```

This generates a deterministic stream of bytes from the key. Same key → same stream → same shifts every time.

### Alphanumeric vs Type-Preserving

| Mode | Digit `0–9` | Uppercase `A–Z` | Lowercase `a–z` | Symbols `=`, `+`, `/` |
|---|---|---|---|---|
| **Alphanumeric** | Shifts within entire `0–9A–Za–z` pool (62 chars) | Same pool | Same pool | Unchanged |
| **Type-Preserving** | Shifts within `0–9` only | Shifts within `A–Z` only | Shifts within `a–z` only | Unchanged |

Symbols are **always unchanged** in both modes — otherwise Base64 padding (`==`) and delimiters (`+`, `/`) would break and the string would become invalid.

### Why the Auth Tag is never FPE-encoded

The GCM auth tag is a mathematical fingerprint of the exact AES ciphertext bytes. The server verifies it against the *raw bytes* before decryption starts. If you FPE-encoded the tag, those bytes would be wrong and every decryption would fail with an auth error. The app deliberately skips FPE on the tag and keeps it raw.

---

## Layer Summary

| Layer | Where it runs | What it does |
|---|---|---|
| **AES-GCM** | Server (Node.js) | Actually encrypts/decrypts bytes using the key |
| **FPE** | Browser only | Scrambles the Base64/Hex output characters |
| **GCM Auth Tag** | Server | Detects tampering before decryption starts |

---

## Quick Usage Reference

### To Encrypt
1. Enter your **plain text**
2. Click **GENERATE** for a new key (or paste your own)
3. Choose **Cipher Mode** (GCM recommended)
4. Click **GENERATE** for an IV
5. Toggle **Format-Preserving Encode Output** ON if desired
6. Click **ENCRYPT**
7. Copy the **FP Encoded** ciphertext and **Auth Tag** separately from the Breakdown

### To Decrypt
1. Toggle **Format-Preserving Decode Input** ON (must match encrypt setting)
2. Paste the **FP-encoded ciphertext** into the Ciphertext field
3. Enter the same **key** and **IV**
4. Paste the raw **Auth Tag** into the GCM Auth Tag field
5. Set Output Format to **PLAINTEXT**
6. Click **DECRYPT**
