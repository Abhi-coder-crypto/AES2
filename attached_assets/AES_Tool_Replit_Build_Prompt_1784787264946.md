# AES Encryption/Decryption Web Tool — Build Prompt for Replit

Paste everything below into Replit's AI Agent (or use it as your own build spec). It covers the math, the algorithm logic, the modes/parameters, and the UI/API structure needed to replicate a devglan-style AES tool.

---

## PROMPT TO GIVE REPLIT

> Build a full-stack web application called **AIRAVATA AES Vault** — an AES Encryption/Decryption tool with a two-panel UI (Encryption on the left, Decryption on the right), similar in functionality to devglan.com's AES tool. Use the technical specification below exactly. Use Node.js + Express for the backend with Node's built-in `crypto` module (OpenSSL-backed, NOT a custom AES implementation) for all actual cipher operations — correctness and security matter more than reinventing the primitives. Use React (or plain HTML/CSS/JS with Tailwind) for the frontend matching the layout described in Section 6.

---

## 1. What AES Actually Is (theory your app is built on)

AES (Advanced Encryption Standard, FIPS-197, derived from the Rijndael cipher) is a **symmetric block cipher**:
- Operates on fixed **128-bit (16-byte) blocks**.
- Supports **three key sizes**: 128, 192, or 256 bits — which fixes the number of internal rounds:

| Key size | Nk (key words) | Nr (rounds) |
|---|---|---|
| AES-128 | 4 | 10 |
| AES-192 | 6 | 12 |
| AES-256 | 8 | 14 |

### 1.1 State representation
The 16-byte block is arranged into a **4×4 byte matrix** (column-major order), called the "state." Every round transformation operates on this matrix.

### 1.2 Key Expansion (Key Schedule)
The original key is expanded into `Nb*(Nr+1)` 32-bit words (Nb = 4 columns), producing one 128-bit round key per round plus one extra. For each new word:
- **RotWord**: cyclically rotate the previous word's 4 bytes left by 1.
- **SubWord**: apply the AES S-box to each byte (see 1.3).
- **XOR with Rcon[i]**: a round constant that is a power of 2 in GF(2⁸) — sequence `01, 02, 04, 08, 10, 20, 40, 80, 1B, 36, ...` (values double each round, reducing mod the irreducible polynomial when they overflow 8 bits).
- This RotWord/SubWord/Rcon step happens only every Nk words; the rest are plain XORs with the word Nk positions back.

### 1.3 The Four Round Transformations (Encryption)

Each of the `Nr` rounds (except special-cased first/last) applies these in order:

1. **SubBytes** — each byte is replaced via a fixed **S-box**, computed as the multiplicative inverse of the byte in GF(2⁸) (with 0x00 mapping to itself), followed by an affine transformation:
   `b'_i = b_i ⊕ b_(i+4)%8 ⊕ b_(i+5)%8 ⊕ b_(i+6)%8 ⊕ b_(i+7)%8 ⊕ c_i` where `c = 0x63`.

2. **ShiftRows** — row *r* (0-indexed) of the state matrix is cyclically shifted **left** by *r* bytes. Row 0 unchanged, row 1 shifts by 1, row 2 by 2, row 3 by 3.

3. **MixColumns** — each column (as a 4-byte vector) is multiplied by a fixed matrix over GF(2⁸):
   ```
   | 02 03 01 01 |
   | 01 02 03 01 |
   | 01 01 02 03 |
   | 03 01 01 02 |
   ```
   (Skipped in the final round.)

4. **AddRoundKey** — XOR the state with the current round key.

**Full encryption sequence:**
`AddRoundKey(round 0) → [SubBytes → ShiftRows → MixColumns → AddRoundKey] × (Nr-1) → SubBytes → ShiftRows → AddRoundKey(final)`

### 1.4 Decryption (Inverse Cipher)
Applies the inverse operations in reverse order: **InvShiftRows** (shift right instead of left), **InvSubBytes** (inverse S-box, derived from the inverse affine transform then GF(2⁸) inverse), **InvMixColumns** (matrix `0E 0B 0D 09 / 09 0E 0B 0D / 0D 09 0E 0B / 0B 0D 09 0E`), and **AddRoundKey** with round keys used in reverse order.

### 1.5 The Galois Field Math (GF(2⁸))
This is the arithmetic that makes SubBytes/MixColumns work:
- **Addition** in GF(2⁸) = bitwise **XOR**.
- **Multiplication** = polynomial multiplication modulo the irreducible polynomial `x⁸+x⁴+x³+x+1` (hex `0x11B`).
- Implement an `xtime(b)` function: `xtime(b) = (b << 1)`, then if the original top bit was 1, XOR with `0x1B` and mask to 8 bits. This is "multiply by 2."
- Multiply by 3, 9, 11, 13, 14 (needed for MixColumns/InvMixColumns) are built from repeated `xtime` calls combined with XOR, e.g. `mul(b,3) = xtime(b) ^ b`.
- The S-box itself is derived from the multiplicative inverse in GF(2⁸) (0 maps to 0) followed by the affine map in 1.3.

*(Your Replit build should NOT hand-implement these primitives for actual crypto operations — Node's `crypto.createCipheriv`/`createDecipheriv` already implements all of this correctly via OpenSSL. Include this math only if you want an optional "How AES Works" explainer/visualizer page in the app.)*

---

## 2. Modes of Operation (the dropdown in your UI)

| Mode | Formula | Needs IV? | Needs padding? | Notes |
|---|---|---|---|---|
| **ECB** | `Cᵢ = E(K, Pᵢ)` | No | Yes (PKCS#7) | Each block encrypted independently — identical plaintext blocks produce identical ciphertext blocks (pattern leakage). Include for compatibility only, with a UI warning. |
| **CBC** | `C₀=IV`, `Cᵢ = E(K, Pᵢ ⊕ Cᵢ₋₁)` | Yes, 16 bytes, random | Yes (PKCS#7) | Classic mode; IV must be random and unpredictable per encryption. |
| **CTR** | Keystream `= E(K, Nonce‖Counter)`, `Cᵢ = Pᵢ ⊕ Keystreamᵢ` | Yes (nonce/counter) | No | Turns block cipher into a stream cipher; parallelizable; nonce must never repeat with the same key. |
| **GCM (Recommended)** | CTR-mode encryption + GHASH authentication | Yes, 12 bytes (96-bit) recommended | No | Authenticated encryption (AEAD) — gives confidentiality **and** integrity/authenticity via an auth tag. Supports optional Additional Authenticated Data (AAD). |

### GCM detail (since it's the default in your screenshot)
- Uses CTR-mode encryption internally, then computes **GHASH** — a polynomial hash over **GF(2¹²⁸)** (irreducible polynomial `x¹²⁸+x⁷+x²+x+1`) across the ciphertext (and any AAD) to produce an authentication tag.
- **Tag length is configurable**: NIST SP 800-38D permits `128, 120, 112, 104, 96` bits (matches the dropdown in your Image 3) — shorter tags trade off some forgery resistance for smaller output.
- On decryption, if the computed tag doesn't match the supplied tag, decryption **must fail** — never return partial/plaintext output on tag mismatch.

---

## 3. Parameters to Expose (matches your screenshots exactly)

**Encryption panel:**
- Plain Text input (textarea)
- Secret Key input + **Generate** button; format toggle: Plain Text / Base64 / Hex
- Cipher Mode dropdown: ECB / CBC / CTR / GCM (Recommended)
- IV input (optional) + **Generate** button; format toggle: Plain Text / Base64 / Hex
- Tag Length dropdown (GCM only): 128 / 120 / 112 / 104 / 96
- Key Size dropdown: 128 / 192 / 256
- Output format toggle: Base64 / Hex
- Encrypt button → Encrypted Output textarea + Copy button

**Decryption panel:** mirrors the above, taking ciphertext + key + IV + mode + tag length + key size, with output format toggle Plain-Text / Base64.

---

## 4. Backend Design (Node.js + Express)

### 4.1 Cipher name mapping
Node's `crypto` module names ciphers as `aes-<keysize>-<mode>`, e.g.:
```
aes-128-cbc, aes-192-cbc, aes-256-cbc
aes-128-ctr, aes-192-ctr, aes-256-ctr
aes-128-gcm, aes-192-gcm, aes-256-gcm
aes-128-ecb, aes-192-ecb, aes-256-ecb
```

### 4.2 Core encrypt function (illustrative)
```js
const crypto = require('crypto');

function encrypt({ plaintext, key, mode, keySize, iv, tagLength = 16 }) {
  const algo = `aes-${keySize}-${mode.toLowerCase()}`;
  const cipherOpts = mode.toLowerCase() === 'gcm' ? { authTagLength: tagLength } : {};
  const cipher = mode.toLowerCase() === 'ecb'
    ? crypto.createCipheriv(algo, key, null)
    : crypto.createCipheriv(algo, key, iv, cipherOpts);

  let encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);

  let tag = null;
  if (mode.toLowerCase() === 'gcm') {
    tag = cipher.getAuthTag(); // append or return separately
  }

  return { ciphertext: encrypted, tag };
}
```

### 4.3 Core decrypt function (illustrative)
```js
function decrypt({ ciphertext, key, mode, keySize, iv, tag, tagLength = 16 }) {
  const algo = `aes-${keySize}-${mode.toLowerCase()}`;
  const cipherOpts = mode.toLowerCase() === 'gcm' ? { authTagLength: tagLength } : {};
  const decipher = mode.toLowerCase() === 'ecb'
    ? crypto.createDecipheriv(algo, key, null)
    : crypto.createDecipheriv(algo, key, iv, cipherOpts);

  if (mode.toLowerCase() === 'gcm') decipher.setAuthTag(tag);

  return Buffer.concat([decipher.update(ciphertext), decipher.final()]); // throws on tag mismatch
}
```

### 4.4 Key/IV generation endpoints
```js
crypto.randomBytes(keySizeInBytes)   // for key
crypto.randomBytes(mode === 'gcm' ? 12 : 16)  // for IV — 12 bytes for GCM, 16 for CBC/CTR
```

### 4.5 API routes
```
POST /api/encrypt
  body: { plaintext, key, keyFormat, mode, keySize, iv, ivFormat, tagLength, outputFormat }
  returns: { ciphertext, iv, tag }

POST /api/decrypt
  body: { ciphertext, inputFormat, key, keyFormat, mode, keySize, iv, ivFormat, tag, tagLength }
  returns: { plaintext } | { error: "Authentication failed" }

POST /api/generate-key   { keySize, format } -> { key }
POST /api/generate-iv    { mode, format }    -> { iv }
```

### 4.6 Format conversion helpers
Need to convert between Plain Text / Base64 / Hex for both key and IV inputs before passing raw Buffers into `crypto`:
```js
function decodeInput(str, format) {
  if (format === 'base64') return Buffer.from(str, 'base64');
  if (format === 'hex') return Buffer.from(str, 'hex');
  return Buffer.from(str, 'utf8'); // plain text
}
```

---

## 5. Validation & Edge Cases (build these in explicitly)

- **Key length must match declared key size** after decoding — e.g., AES-256 needs exactly 32 bytes; reject and show a clear error otherwise (this is the #1 source of confusing crypto errors).
- **IV length**: 16 bytes for CBC/CTR/ECB(unused); 12 bytes recommended for GCM (Node allows other lengths for GCM but 12 is standard — stick to it for simplicity).
- **ECB needs no IV** — grey out/hide the IV field when ECB is selected, matching real cryptographic behavior.
- **GCM auth tag mismatch → hard failure**, never return partial plaintext.
- **Padding**: CBC/ECB auto-pad via PKCS#7 (Node does this automatically); CTR/GCM need no padding.
- Show a **security warning banner** when ECB is selected (pattern leakage risk) — this is good practice devglan doesn't even bother with, and it'll make your tool feel more polished/credible for a hackathon or portfolio submission.

---

## 6. Frontend Layout Spec

Two-column responsive layout:
- **Left column — "AES Encryption"**: Plain Text textarea → Secret Key input (+Generate, +format toggle) → Cipher Mode dropdown → IV input (+Generate, +format toggle) → Tag Length dropdown (conditionally shown only for GCM) → Key Size dropdown → Output Format toggle → Encrypt button → Output textarea (+Copy button).
- **Right column — "AES Decryption"**: mirrors left column, consuming ciphertext instead of producing it.
- Use conditional rendering: Tag Length field only visible/enabled when Mode === GCM; IV field disabled when Mode === ECB.
- Component library: plain React state (`useState`) is enough — no need for Redux. Tailwind for styling per the frontend-design conventions (clean cards, one accent color, no default-looking UI).

---

## 7. Security Notes to Bake Into the Product (and its docs/about page)

- Default the mode dropdown to **GCM** — it's authenticated encryption and the safest general-purpose default.
- Never reuse a (key, IV/nonce) pair for CTR or GCM — this catastrophically breaks security. Consider a UI note reminding users of this.
- ECB is included for compatibility/education, not recommended — say so in the UI, same spirit as devglan's own tool.
- This is a client-facing/educational tool, not a KMS — don't persist plaintext keys server-side; treat all crypto material as ephemeral, in-memory only for the duration of the request.

---

## 8. Suggested Tech Stack Summary

- **Backend**: Node.js + Express + built-in `crypto` module (no third-party crypto libs needed).
- **Frontend**: React + Tailwind (or plain HTML/CSS/JS if you want zero build step on Replit).
- **Alternative stack**: Python + Flask + `pycryptodome` if you'd rather keep it in your ML/Python stack — same algorithm/mode/parameter logic applies, just swap `crypto.createCipheriv` for `Crypto.Cipher.AES.new(key, mode, iv)`.

---

*End of spec — ready to paste into Replit as-is, or trim sections 1/1.1–1.5 (pure math) if you only want the working app without the theory explainer.*
