import { Router, type IRouter } from "express";
import crypto from "crypto";
import {
  EncryptBody,
  EncryptResponse,
  DecryptBody,
  DecryptResponse,
  GenerateKeyBody,
  GenerateKeyResponse,
  GenerateIvBody,
  GenerateIvResponse,
} from "@workspace/api-zod";

const router: IRouter = Router();

// ─── Format helpers ──────────────────────────────────────────────────────────

function decodeInput(str: string, format: string): Buffer {
  if (format === "base64") return Buffer.from(str, "base64");
  if (format === "hex") return Buffer.from(str, "hex");
  return Buffer.from(str, "utf8"); // plaintext
}

function encodeOutput(buf: Buffer, format: string): string {
  if (format === "base64") return buf.toString("base64");
  if (format === "hex") return buf.toString("hex");
  return buf.toString("utf8");
}

// ─── Encrypt ─────────────────────────────────────────────────────────────────

router.post("/encrypt", async (req, res): Promise<void> => {
  const parsed = EncryptBody.safeParse(req.body);
  if (!parsed.success) {
    const firstIssue = parsed.error.issues[0];
    const field = firstIssue?.path.join(".") || "input";
    const message = firstIssue?.message || "Invalid request";
    res.status(400).json({ error: `Validation error on '${field}': ${message}` });
    return;
  }

  const {
    plaintext,
    key,
    keyFormat,
    mode,
    keySize,
    iv,
    ivFormat,
    tagLength,
    outputFormat,
  } = parsed.data;

  try {
    const keyBuf = decodeInput(key, keyFormat);
    const expectedKeyBytes = keySize / 8;
    if (keyBuf.length !== expectedKeyBytes) {
      res.status(400).json({
        error: `Key length mismatch: AES-${keySize} requires exactly ${expectedKeyBytes} bytes, but got ${keyBuf.length} bytes. Check key format and value.`,
      });
      return;
    }

    const algo = `aes-${keySize}-${mode.toLowerCase()}`;
    const tagLenBits = tagLength ?? 128;
    const tagLenBytes = tagLenBits / 8;

    let ivBuf: Buffer | null = null;
    if (mode !== "ECB") {
      if (!iv || !ivFormat) {
        res.status(400).json({ error: `IV is required for ${mode} mode.` });
        return;
      }
      ivBuf = decodeInput(iv, ivFormat);
      // CBC and CTR strictly require 16-byte IVs; GCM accepts any positive
      // length (Node/OpenSSL will hash longer IVs down internally, matching
      // the behaviour of devglan and other common tools).
      if (mode !== "GCM" && ivBuf.length !== 16) {
        res.status(400).json({
          error: `IV length mismatch: ${mode} requires 16 bytes, but got ${ivBuf.length} bytes.`,
        });
        return;
      }
      if (mode === "GCM" && ivBuf.length === 0) {
        res.status(400).json({ error: "GCM IV must not be empty." });
        return;
      }
    }

    const cipherOpts =
      mode === "GCM" ? { authTagLength: tagLenBytes } : undefined;
    const cipher =
      mode === "ECB"
        ? crypto.createCipheriv(algo, keyBuf, null)
        : crypto.createCipheriv(algo, keyBuf, ivBuf!, cipherOpts as any);

    const encrypted = Buffer.concat([
      cipher.update(plaintext, "utf8"),
      cipher.final(),
    ]);

    let tag: string | null = null;
    if (mode === "GCM") {
      const rawTag = (cipher as crypto.CipherGCM).getAuthTag();
      tag = encodeOutput(rawTag, outputFormat);
    }

    const ciphertext = encodeOutput(encrypted, outputFormat);
    const ivOut = ivBuf ? encodeOutput(ivBuf, outputFormat) : null;

    const result = EncryptResponse.parse({
      ciphertext,
      iv: ivOut,
      tag,
      outputFormat,
    });

    res.json(result);
  } catch (err: any) {
    req.log.error({ err }, "Encryption failed");
    res.status(400).json({ error: err.message ?? "Encryption failed" });
  }
});

// ─── Decrypt ─────────────────────────────────────────────────────────────────

router.post("/decrypt", async (req, res): Promise<void> => {
  const parsed = DecryptBody.safeParse(req.body);
  if (!parsed.success) {
    const firstIssue = parsed.error.issues[0];
    const field = firstIssue?.path.join(".") || "input";
    const message = firstIssue?.message || "Invalid request";
    res.status(400).json({ error: `Validation error on '${field}': ${message}` });
    return;
  }

  const {
    ciphertext,
    inputFormat,
    key,
    keyFormat,
    mode,
    keySize,
    iv,
    ivFormat,
    tag,
    tagLength,
    outputFormat,
  } = parsed.data;

  try {
    const keyBuf = decodeInput(key, keyFormat);
    const expectedKeyBytes = keySize / 8;
    if (keyBuf.length !== expectedKeyBytes) {
      res.status(400).json({
        error: `Key length mismatch: AES-${keySize} requires exactly ${expectedKeyBytes} bytes, but got ${keyBuf.length} bytes. Check key format and value.`,
      });
      return;
    }

    const ciphertextBuf = decodeInput(ciphertext, inputFormat);
    const algo = `aes-${keySize}-${mode.toLowerCase()}`;
    const tagLenBits = tagLength ?? 128;
    const tagLenBytes = tagLenBits / 8;

    let ivBuf: Buffer | null = null;
    if (mode !== "ECB") {
      if (!iv || !ivFormat) {
        res.status(400).json({ error: `IV is required for ${mode} mode.` });
        return;
      }
      ivBuf = decodeInput(iv, ivFormat);
      if (mode !== "GCM" && ivBuf.length !== 16) {
        res.status(400).json({
          error: `IV length mismatch: ${mode} requires 16 bytes, but got ${ivBuf.length} bytes.`,
        });
        return;
      }
      if (mode === "GCM" && ivBuf.length === 0) {
        res.status(400).json({ error: "GCM IV must not be empty." });
        return;
      }
    }

    if (mode === "GCM" && !tag) {
      res.status(400).json({ error: "Auth tag is required for GCM decryption." });
      return;
    }

    const cipherOpts =
      mode === "GCM" ? { authTagLength: tagLenBytes } : undefined;
    const decipher =
      mode === "ECB"
        ? crypto.createDecipheriv(algo, keyBuf, null)
        : crypto.createDecipheriv(algo, keyBuf, ivBuf!, cipherOpts as any);

    if (mode === "GCM") {
      const tagBuf = decodeInput(tag!, inputFormat);
      (decipher as crypto.DecipherGCM).setAuthTag(tagBuf);
    }

    const decrypted = Buffer.concat([
      decipher.update(ciphertextBuf),
      decipher.final(),
    ]);

    let plaintextOut: string;
    if (outputFormat === "base64") {
      plaintextOut = decrypted.toString("base64");
    } else {
      plaintextOut = decrypted.toString("utf8");
    }

    const result = DecryptResponse.parse({ plaintext: plaintextOut });
    res.json(result);
  } catch (err: any) {
    req.log.error({ err }, "Decryption failed");
    // GCM tag mismatch shows up as "Unsupported state" or similar
    const msg: string = err.message ?? "Decryption failed";
    const isAuthFailure =
      msg.toLowerCase().includes("unsupported state") ||
      msg.toLowerCase().includes("authentication") ||
      msg.toLowerCase().includes("bad decrypt");
    res.status(400).json({
      error: isAuthFailure
        ? "Authentication failed: GCM tag mismatch. Ciphertext may be corrupted or the wrong key/IV/tag was supplied."
        : msg,
    });
  }
});

// ─── Generate Key ─────────────────────────────────────────────────────────────

router.post("/generate-key", async (req, res): Promise<void> => {
  const parsed = GenerateKeyBody.safeParse(req.body);
  if (!parsed.success) {
    const firstIssue = parsed.error.issues[0];
    const field = firstIssue?.path.join(".") || "input";
    const message = firstIssue?.message || "Invalid request";
    res.status(400).json({ error: `Validation error on '${field}': ${message}` });
    return;
  }

  const { keySize, format } = parsed.data;
  const keyBytes = keySize / 8;
  const rawKey = crypto.randomBytes(keyBytes);
  const key = encodeOutput(rawKey, format);

  const result = GenerateKeyResponse.parse({ key, format });
  res.json(result);
});

// ─── Generate IV ──────────────────────────────────────────────────────────────

router.post("/generate-iv", async (req, res): Promise<void> => {
  const parsed = GenerateIvBody.safeParse(req.body);
  if (!parsed.success) {
    const firstIssue = parsed.error.issues[0];
    const field = firstIssue?.path.join(".") || "input";
    const message = firstIssue?.message || "Invalid request";
    res.status(400).json({ error: `Validation error on '${field}': ${message}` });
    return;
  }

  const { mode, format } = parsed.data;
  const ivBytes = mode === "GCM" ? 12 : 16;
  const rawIv = crypto.randomBytes(ivBytes);
  const iv = encodeOutput(rawIv, format);

  const result = GenerateIvResponse.parse({ iv, format });
  res.json(result);
});

export default router;
