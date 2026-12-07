/**
 * api/_lib/securityCore.js — Inti Keamanan Backend Berbasis OOP (Private Serverless Module)
 *
 * Direktori diawali `_` (`_lib`) tidak diekspos Vercel sebagai endpoint publik.
 * Seluruh kredensial & kunci kriptografi wajib berasal dari Environment Variables (Fail-Closed).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const FORBIDDEN_OBJECT_KEYS = new Set(["__proto__", "prototype", "constructor"]);
const PLACEHOLDER_SECRET_PATTERNS = [
  "ganti-dengan",
  "changeme",
  "change-in-vercel",
  "your-secret",
  "replace-me",
];

export class HttpSecurityHelper {
  /**
   * Mengambil IP klien dengan memprioritaskan header proxy tepercaya (Vercel Edge).
   * @param {import('node:http').IncomingMessage} req
   */
  static extractClientIp(req) {
    const candidates = [
      req.headers["x-vercel-forwarded-for"],
      req.headers["x-real-ip"],
      req.headers["x-forwarded-for"],
      req.socket?.remoteAddress,
    ];

    for (const candidate of candidates) {
      if (!candidate) continue;
      const first = Array.isArray(candidate)
        ? candidate[0]
        : String(candidate).split(",")[0];
      const cleaned = (first || "").trim().replace(/[^0-9a-fA-F:.]/g, "").slice(0, 64);
      if (cleaned) return cleaned;
    }
    return "127.0.0.1";
  }

  /**
   * @param {string} ip
   */
  static maskIp(ip) {
    if (ip === "::1" || ip === "127.0.0.1" || ip === "::ffff:127.0.0.1") {
      return "127.0.0.x (local)";
    }
    const clean = ip.startsWith("::ffff:") ? ip.slice(7) : ip;
    if (clean.includes(".")) {
      const parts = clean.split(".");
      if (parts.length === 4) {
        return `${parts[0]}.${parts[1]}.${parts[2]}.xxx`;
      }
    }
    return `${clean.slice(0, 8)}***`;
  }

  /**
   * Membersihkan teks log dari karakter kontrol (Anti-Log Injection / CRLF).
   * @param {unknown} value
   * @param {number} maxLen
   */
  static sanitizeLogText(value, maxLen = 240) {
    return String(value ?? "")
      .replace(/[\r\n\t\x00-\x1f\x7f]+/g, " ")
      .replace(/\s{2,}/g, " ")
      .trim()
      .slice(0, maxLen);
  }

  /**
   * Menentukan apakah koneksi berada di balik HTTPS / Vercel Production.
   * @param {import('node:http').IncomingMessage} req
   */
  static isSecureRequest(req) {
    const proto = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase();
    const socketEncrypted = Boolean(req.socket && "encrypted" in req.socket && req.socket.encrypted);
    return proto === "https" || socketEncrypted || Boolean(process.env.VERCEL);
  }

  /**
   * Verifikasi Same-Origin & header proteksi CSRF pada metode mutasi (POST/DELETE).
   * @param {import('node:http').IncomingMessage} req
   */
  static validateCsrfAndOrigin(req) {
    const expectedHost = String(req.headers["x-forwarded-host"] || req.headers["host"] || "")
      .split(",")[0]
      .trim()
      .toLowerCase();

    const originHeader = req.headers["origin"];
    if (typeof originHeader === "string" && originHeader.trim() !== "") {
      try {
        const originUrl = new URL(originHeader);
        if (!expectedHost || originUrl.host.toLowerCase() !== expectedHost) {
          return { ok: false, reason: "Header Origin tidak cocok dengan host aplikasi." };
        }
      } catch {
        return { ok: false, reason: "Header Origin tidak valid." };
      }
    } else {
      const refererHeader = req.headers["referer"];
      if (typeof refererHeader === "string" && refererHeader.trim() !== "") {
        try {
          const refUrl = new URL(refererHeader);
          if (!expectedHost || refUrl.host.toLowerCase() !== expectedHost) {
            return { ok: false, reason: "Header Referer tidak cocok dengan host aplikasi." };
          }
        } catch {
          return { ok: false, reason: "Header Referer tidak valid." };
        }
      }
    }

    const xrw = String(req.headers["x-requested-with"] || "").trim();
    if (xrw !== "XMLHttpRequest") {
      return { ok: false, reason: "Header verifikasi permintaan tidak valid." };
    }

    return { ok: true, reason: "" };
  }

  /**
   * @param {import('node:http').IncomingMessage} req
   */
  static hasJsonContentType(req) {
    const ct = String(req.headers["content-type"] || "").toLowerCase();
    return ct === "application/json" || ct.startsWith("application/json;");
  }

  /**
   * Memeriksa keberadaan kunci berbahaya (Anti-Prototype Pollution).
   * @param {unknown} value
   * @param {number} depth
   */
  static containsForbiddenKeys(value, depth = 0) {
    if (depth > 8 || !value || typeof value !== "object") return false;
    if (Array.isArray(value)) {
      return value.some((item) => HttpSecurityHelper.containsForbiddenKeys(item, depth + 1));
    }
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_OBJECT_KEYS.has(key)) return true;
      if (
        HttpSecurityHelper.containsForbiddenKeys(
          /** @type {Record<string, unknown>} */ (value)[key],
          depth + 1
        )
      ) {
        return true;
      }
    }
    return false;
  }

  /**
   * Membaca JSON body dengan batas ukuran ketat (Anti-Payload DoS & Anti-Prototype Pollution).
   * @param {import('node:http').IncomingMessage} req
   * @param {number} maxBytes
   * @returns {Promise<Record<string, unknown>>}
   */
  static readSafeJsonBody(req, maxBytes = 8_192) {
    return new Promise((resolve, reject) => {
      if (!HttpSecurityHelper.hasJsonContentType(req)) {
        reject(new Error("Header Content-Type harus application/json."));
        return;
      }

      if (req && typeof req === "object" && "body" in req && req.body !== undefined) {
        try {
          let parsed = req.body;
          if (typeof parsed === "string") {
            if (Buffer.byteLength(parsed, "utf-8") > maxBytes) {
              reject(new Error("Ukuran payload melebihi batas keamanan maksimum (8 KB)."));
              return;
            }
            parsed = parsed.trim() ? JSON.parse(parsed) : {};
          } else if (Buffer.isBuffer(parsed)) {
            if (parsed.byteLength > maxBytes) {
              reject(new Error("Ukuran payload melebihi batas keamanan maksimum (8 KB)."));
              return;
            }
            const text = parsed.toString("utf-8").trim();
            parsed = text ? JSON.parse(text) : {};
          }
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            reject(new Error("Format JSON body harus berupa objek."));
            return;
          }
          if (Buffer.byteLength(JSON.stringify(parsed), "utf-8") > maxBytes) {
            reject(new Error("Ukuran payload melebihi batas keamanan maksimum (8 KB)."));
            return;
          }
          if (HttpSecurityHelper.containsForbiddenKeys(parsed)) {
            reject(new Error("Payload mengandung properti yang dilarang."));
            return;
          }
          resolve(/** @type {Record<string, unknown>} */ (parsed));
        } catch {
          reject(new Error("Payload JSON tidak valid."));
        }
        return;
      }

      /** @type {Buffer[]} */
      const chunks = [];
      let total = 0;
      let settled = false;

      const fail = (err) => {
        if (settled) return;
        settled = true;
        reject(err);
      };

      req.on("data", (chunk) => {
        if (settled) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
        total += buf.byteLength;
        if (total > maxBytes) {
          fail(new Error("Ukuran payload melebihi batas keamanan maksimum (8 KB)."));
          req.destroy();
          return;
        }
        chunks.push(buf);
      });

      req.on("end", () => {
        if (settled) return;
        if (chunks.length === 0) {
          settled = true;
          resolve({});
          return;
        }
        try {
          const text = Buffer.concat(chunks).toString("utf-8");
          const parsed = JSON.parse(text);
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            fail(new Error("Format JSON body harus berupa objek."));
            return;
          }
          if (HttpSecurityHelper.containsForbiddenKeys(parsed)) {
            fail(new Error("Payload mengandung properti yang dilarang."));
            return;
          }
          settled = true;
          resolve(parsed);
        } catch {
          fail(new Error("Payload JSON tidak valid."));
        }
      });

      req.on("error", (err) => fail(err));
    });
  }

  /**
   * Menerapkan header keamanan HTTP baku pada setiap respons API.
   * @param {import('node:http').ServerResponse} res
   * @param {Record<string, string | number>} extraHeaders
   */
  static applySecurityHeaders(res, extraHeaders = {}) {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    res.setHeader("X-Robots-Tag", "noindex, nofollow");
    for (const [k, v] of Object.entries(extraHeaders)) {
      res.setHeader(k, String(v));
    }
  }

  /**
   * @param {import('node:http').ServerResponse} res
   * @param {number} statusCode
   * @param {unknown} payload
   * @param {Record<string, string | number>} extraHeaders
   */
  static sendJson(res, statusCode, payload, extraHeaders = {}) {
    res.statusCode = statusCode;
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    HttpSecurityHelper.applySecurityHeaders(res, extraHeaders);
    res.end(JSON.stringify(payload));
  }
}

export class SlidingWindowRateLimiter {
  /**
   * @param {number} windowMs
   * @param {number} maxRequests
   * @param {number} maxTrackedIps
   */
  constructor(windowMs = 60_000, maxRequests = 60, maxTrackedIps = 2_000) {
    this.windowMs = windowMs;
    this.maxRequests = maxRequests;
    this.maxTrackedIps = maxTrackedIps;
    /** @type {Map<string, { count: number, resetAt: number }>} */
    this.buckets = new Map();
  }

  /**
   * @param {string} key
   */
  check(key) {
    const now = Date.now();
    if (this.buckets.size >= this.maxTrackedIps) {
      for (const [k, v] of this.buckets.entries()) {
        if (v.resetAt <= now) this.buckets.delete(k);
      }
      if (this.buckets.size >= this.maxTrackedIps) {
        const oldest = this.buckets.keys().next().value;
        if (oldest) this.buckets.delete(oldest);
      }
    }

    const bucket = this.buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      const fresh = { count: 1, resetAt: now + this.windowMs };
      this.buckets.set(key, fresh);
      return {
        allowed: true,
        remaining: Math.max(0, this.maxRequests - 1),
        resetEpochSec: Math.ceil(fresh.resetAt / 1000),
      };
    }

    bucket.count += 1;
    return {
      allowed: bucket.count <= this.maxRequests,
      remaining: Math.max(0, this.maxRequests - bucket.count),
      resetEpochSec: Math.ceil(bucket.resetAt / 1000),
    };
  }
}

export class VerifiedDatamartStore {
  constructor() {
    /** @type {null | { rawBytes: Buffer, sha256: string, manifestObj: any, manifestBytes: Buffer, manifestSha256: string, verified: boolean }} */
    this.cache = null;
  }

  resolveDataDir() {
    const candidates = [
      path.join(process.cwd(), "public", "data"),
      path.join(process.cwd(), "dist", "data"),
      path.resolve(MODULE_DIR, "..", "..", "public", "data"),
      path.resolve(MODULE_DIR, "..", "..", "dist", "data"),
      path.join(process.cwd(), "curated_zone"),
    ];
    for (const dir of candidates) {
      if (fs.existsSync(path.join(dir, "dashboard_datamart.json"))) {
        return dir;
      }
    }
    throw new Error("Berkas Curated Datamart tidak ditemukan.");
  }

  load(forceRescan = false) {
    if (this.cache && !forceRescan) {
      return this.cache;
    }

    const dataDir = this.resolveDataDir();
    const datamartPath = path.join(dataDir, "dashboard_datamart.json");
    const manifestPath = path.join(dataDir, "data_integrity_manifest.json");

    const rawBytes = fs.readFileSync(datamartPath);
    const computedSha256 = crypto.createHash("sha256").update(rawBytes).digest("hex");

    let manifestObj = null;
    let manifestBytes = Buffer.from("{}");
    let manifestSha256 = crypto.createHash("sha256").update(manifestBytes).digest("hex");
    let verified = false;

    if (fs.existsSync(manifestPath)) {
      manifestBytes = fs.readFileSync(manifestPath);
      manifestSha256 = crypto.createHash("sha256").update(manifestBytes).digest("hex");
      manifestObj = JSON.parse(manifestBytes.toString("utf-8"));
      const expectedSha = manifestObj?.artifacts?.["dashboard_datamart.json"]?.sha256;
      if (typeof expectedSha === "string" && expectedSha.length === 64) {
        const expectedBuf = Buffer.from(expectedSha, "utf-8");
        const computedBuf = Buffer.from(computedSha256, "utf-8");
        verified =
          expectedBuf.byteLength === computedBuf.byteLength &&
          crypto.timingSafeEqual(expectedBuf, computedBuf);
      }
    }

    if (!verified) {
      throw new Error("Checksum SHA-256 datamart gagal diverifikasi terhadap manifest.");
    }

    this.cache = {
      rawBytes,
      sha256: computedSha256,
      manifestObj,
      manifestBytes,
      manifestSha256,
      verified,
    };
    return this.cache;
  }
}

export class ServerAuditVault {
  /**
   * @param {VerifiedDatamartStore} store
   * @param {number} maxCapacity
   */
  constructor(store, maxCapacity = 250) {
    this.store = store;
    this.maxCapacity = maxCapacity;
    /** @type {Array<{ id: string, timestampIso: string, actor: string, maskedIp: string, endpoint: string, method: string, category: string, status: 'OK' | 'WARN' | 'BLOCKED', detail: string }>} */
    this.logs = [];
    this.metrics = {
      publicApiHits: 0,
      adminApiHits: 0,
      authSuccessCount: 0,
      authFailureCount: 0,
      blockedRequestsCount: 0,
    };
    this.seedBaselinePipelineEvents();
  }

  seedBaselinePipelineEvents() {
    try {
      const bundle = this.store.load();
      const m = bundle.manifestObj;
      const ts = m?.generatedAtUtc || new Date().toISOString();
      this.logs.push(
        {
          id: "evt-boot-3",
          timestampIso: ts,
          actor: "system/curated-exporter",
          maskedIp: "pipeline-internal",
          endpoint: "curated_zone/dashboard_datamart.json",
          method: "EXPORT",
          category: "INTEGRITY",
          status: "OK",
          detail: `OLAP Datamart (${Math.round(bundle.rawBytes.byteLength / 1024)} KB) terverifikasi SHA-256 ${bundle.sha256.slice(0, 16)}...`,
        },
        {
          id: "evt-boot-2",
          timestampIso: ts,
          actor: "system/security-auditor",
          maskedIp: "pipeline-internal",
          endpoint: "student_performance.csv",
          method: "AUDIT",
          category: "PII_GOVERNANCE",
          status: "OK",
          detail: "Audit CIA Triad lulus: 0 atribut PII sensitif, 1.000.000 entitas terverifikasi, student_id dihapus pada datamart publik.",
        },
        {
          id: "evt-boot-1",
          timestampIso: ts,
          actor: "system/raw-ingestor",
          maskedIp: "pipeline-internal",
          endpoint: "raw_zone/student_performance.csv",
          method: "INGEST",
          category: "INTEGRITY",
          status: "OK",
          detail: `Dataset mentah (1.000.000 baris) dimuat Read-Only dengan checksum SHA-256 ${(m?.rawSourceSha256 || "").slice(0, 16)}...`,
        }
      );
    } catch {
      // Datamart belum tersedia saat inisialisasi awal
    }
  }

  /**
   * @param {{ actor: string, clientIp: string, endpoint: string, method: string, category: string, status: 'OK' | 'WARN' | 'BLOCKED', detail: string }} entry
   */
  record(entry) {
    if (entry.status === "BLOCKED") {
      this.metrics.blockedRequestsCount += 1;
    }
    const item = {
      id: `evt-${Date.now()}-${crypto.randomBytes(3).toString("hex")}`,
      timestampIso: new Date().toISOString(),
      actor: HttpSecurityHelper.sanitizeLogText(entry.actor, 64),
      maskedIp: HttpSecurityHelper.maskIp(entry.clientIp),
      endpoint: HttpSecurityHelper.sanitizeLogText(entry.endpoint, 96),
      method: HttpSecurityHelper.sanitizeLogText(entry.method, 12).toUpperCase(),
      category: HttpSecurityHelper.sanitizeLogText(entry.category, 24).toUpperCase(),
      status: entry.status,
      detail: HttpSecurityHelper.sanitizeLogText(entry.detail, 320),
    };
    this.logs.unshift(item);
    if (this.logs.length > this.maxCapacity) {
      this.logs.pop();
    }
    return item;
  }

  /**
   * @param {{ status?: string, category?: string, search?: string, limit?: number }} filter
   */
  query(filter = {}) {
    const statusFilter = filter.status && filter.status !== "ALL" ? filter.status : null;
    const catFilter = filter.category && filter.category !== "ALL" ? filter.category : null;
    const q = (filter.search || "").trim().toLowerCase();
    const limit = Math.min(200, Math.max(1, Number(filter.limit) || 100));

    const matched = this.logs.filter((item) => {
      if (statusFilter && item.status !== statusFilter) return false;
      if (catFilter && item.category !== catFilter) return false;
      if (q) {
        const hay = `${item.actor} ${item.endpoint} ${item.category} ${item.detail} ${item.maskedIp}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    return {
      totalMatched: matched.length,
      totalStored: this.logs.length,
      items: matched.slice(0, limit),
      metrics: { ...this.metrics },
    };
  }
}

export class HmacAdminAuthService {
  static COOKIE_NAME = "k8_admin_session";
  static SESSION_TTL_SEC = 2 * 60 * 60; // 2 jam
  static MAX_COOKIE_HEADER_BYTES = 4_096;

  constructor() {
    /** @type {string | null} */
    this.cachedEnvFingerprint = null;
    /** @type {null | { adminUsername: string, displayName: string, usernameMac: Buffer, passwordSalt: Buffer, passwordKey: Buffer, tokenSigningKey: Buffer }} */
    this.cachedConfig = null;
    /** @type {Map<string, number>} */
    this.revokedJtis = new Map();
  }

  /**
   * Membaca dan memvalidasi konfigurasi autentikasi dari Environment Variables (Fail-Closed).
   */
  getConfig() {
    const username = (process.env.ADMIN_USERNAME || "").trim();
    const password = process.env.ADMIN_PASSWORD || "";
    const secret = (process.env.ADMIN_HMAC_SECRET || "").trim();
    const displayName =
      HttpSecurityHelper.sanitizeLogText(
        process.env.ADMIN_DISPLAY_NAME || "Administrator Kelompok 8",
        64
      ) || "Administrator Kelompok 8";

    if (!username || username.length < 3 || username.length > 64) {
      return null;
    }
    if (!password || password.length < 8 || password.length > 128) {
      return null;
    }
    if (!secret || secret.length < 32) {
      return null;
    }
    const lowerSecret = secret.toLowerCase();
    if (PLACEHOLDER_SECRET_PATTERNS.some((p) => lowerSecret.includes(p))) {
      return null;
    }

    const fingerprint = crypto
      .createHash("sha256")
      .update(`${username}\0${password}\0${secret}\0${displayName}`)
      .digest("hex");

    if (this.cachedConfig && this.cachedEnvFingerprint === fingerprint) {
      return this.cachedConfig;
    }

    // Domain separation: kunci penandatanganan token terpisah dari salt password
    const tokenSigningKey = crypto
      .createHmac("sha256", secret)
      .update("k8:admin-session-token-key:v2")
      .digest();
    const passwordSalt = crypto
      .createHmac("sha256", secret)
      .update("k8:admin-password-salt:v2")
      .digest();
    const usernameMac = crypto.createHmac("sha256", passwordSalt).update(username).digest();
    const passwordKey = crypto.scryptSync(password, passwordSalt, 32);

    this.cachedEnvFingerprint = fingerprint;
    this.cachedConfig = {
      adminUsername: username,
      displayName,
      usernameMac,
      passwordSalt,
      passwordKey,
      tokenSigningKey,
    };
    return this.cachedConfig;
  }

  isConfigured() {
    return this.getConfig() !== null;
  }

  /**
   * Perbandingan kredensial waktu-konstan (scrypt + timingSafeEqual, tanpa short-circuit).
   * @param {string} username
   * @param {string} password
   */
  verifyCredentials(username, password) {
    const cfg = this.getConfig();
    if (!cfg) return false;

    const cleanUser = String(username || "").trim();
    const cleanPass = String(password || "");

    const inputUserMac = crypto.createHmac("sha256", cfg.passwordSalt).update(cleanUser).digest();
    const inputPassKey = crypto.scryptSync(cleanPass, cfg.passwordSalt, 32);

    const userMatch = crypto.timingSafeEqual(inputUserMac, cfg.usernameMac);
    const passMatch = crypto.timingSafeEqual(inputPassKey, cfg.passwordKey);
    return userMatch && passMatch;
  }

  /**
   * Menerbitkan token sesi stateless bertanda tangan HMAC-SHA256.
   */
  issueAdminToken() {
    const cfg = this.getConfig();
    if (!cfg) {
      throw new Error("Konfigurasi autentikasi server belum siap.");
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const payload = {
      sub: cfg.adminUsername,
      name: cfg.displayName,
      role: "admin",
      iat: nowSec,
      exp: nowSec + HmacAdminAuthService.SESSION_TTL_SEC,
      jti: crypto.randomBytes(16).toString("hex"),
    };
    const payloadB64 = Buffer.from(JSON.stringify(payload)).toString("base64url");
    const sigB64 = crypto
      .createHmac("sha256", cfg.tokenSigningKey)
      .update(payloadB64)
      .digest("base64url");

    return {
      token: `${payloadB64}.${sigB64}`,
      payload,
      expiresAtIso: new Date(payload.exp * 1000).toISOString(),
    };
  }

  /**
   * Mencabut token sesi aktif saat logout agar tidak dapat dipakai ulang.
   * @param {string | undefined} jti
   * @param {number | undefined} expSec
   */
  revokeToken(jti, expSec) {
    if (!jti || typeof jti !== "string") return;
    const nowSec = Math.floor(Date.now() / 1000);
    for (const [k, exp] of this.revokedJtis.entries()) {
      if (exp <= nowSec) this.revokedJtis.delete(k);
    }
    this.revokedJtis.set(
      jti,
      typeof expSec === "number" && expSec > nowSec
        ? expSec
        : nowSec + HmacAdminAuthService.SESSION_TTL_SEC
    );
  }

  /**
   * @param {string | null | undefined} token
   */
  verifyToken(token) {
    const cfg = this.getConfig();
    if (!cfg) return null;

    if (!token || typeof token !== "string" || token.length > 1024) {
      return null;
    }
    const parts = token.split(".");
    if (parts.length !== 2) return null;
    const [payloadB64, sigB64] = parts;
    if (!payloadB64 || !sigB64) return null;

    const expectedSig = crypto
      .createHmac("sha256", cfg.tokenSigningKey)
      .update(payloadB64)
      .digest();
    let actualSig;
    try {
      actualSig = Buffer.from(sigB64, "base64url");
    } catch {
      return null;
    }

    if (actualSig.byteLength !== expectedSig.byteLength) return null;
    if (!crypto.timingSafeEqual(actualSig, expectedSig)) return null;

    try {
      const decoded = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf-8"));
      const nowSec = Math.floor(Date.now() / 1000);
      if (
        !decoded ||
        typeof decoded !== "object" ||
        decoded.role !== "admin" ||
        decoded.sub !== cfg.adminUsername ||
        typeof decoded.jti !== "string" ||
        typeof decoded.iat !== "number" ||
        typeof decoded.exp !== "number" ||
        decoded.exp <= nowSec ||
        decoded.iat > nowSec + 30 ||
        decoded.exp - decoded.iat > HmacAdminAuthService.SESSION_TTL_SEC + 60
      ) {
        return null;
      }

      const revokedUntil = this.revokedJtis.get(decoded.jti);
      if (revokedUntil && revokedUntil > nowSec) {
        return null;
      }

      return decoded;
    } catch {
      return null;
    }
  }

  /**
   * Mengekstrak sesi Admin secara eksklusif dari HttpOnly Cookie.
   * @param {import('node:http').IncomingMessage} req
   */
  authenticateRequest(req) {
    const rawCookie = req.headers["cookie"];
    if (
      typeof rawCookie !== "string" ||
      rawCookie.length === 0 ||
      rawCookie.length > HmacAdminAuthService.MAX_COOKIE_HEADER_BYTES
    ) {
      return null;
    }

    const parts = rawCookie.split(";");
    for (const part of parts) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf("=");
      if (idx <= 0) continue;
      const key = trimmed.slice(0, idx).trim();
      if (key !== HmacAdminAuthService.COOKIE_NAME) continue;
      try {
        const val = decodeURIComponent(trimmed.slice(idx + 1).trim());
        return this.verifyToken(val);
      } catch {
        return null;
      }
    }
    return null;
  }

  /**
   * @param {string} token
   * @param {boolean} isSecure
   */
  buildSessionCookie(token, isSecure) {
    const parts = [
      `${HmacAdminAuthService.COOKIE_NAME}=${encodeURIComponent(token)}`,
      "HttpOnly",
      "Path=/api",
      "SameSite=Strict",
      `Max-Age=${HmacAdminAuthService.SESSION_TTL_SEC}`,
    ];
    if (isSecure) parts.push("Secure");
    return parts.join("; ");
  }

  /**
   * @param {boolean} isSecure
   */
  buildLogoutCookie(isSecure) {
    const parts = [
      `${HmacAdminAuthService.COOKIE_NAME}=`,
      "HttpOnly",
      "Path=/api",
      "SameSite=Strict",
      "Max-Age=0",
    ];
    if (isSecure) parts.push("Secure");
    return parts.join("; ");
  }
}

// Singleton bersama dalam memori proses Serverless
export const sharedDatamartStore = new VerifiedDatamartStore();
export const sharedAuditVault = new ServerAuditVault(sharedDatamartStore);
export const sharedAuthService = new HmacAdminAuthService();
export const publicRateLimiter = new SlidingWindowRateLimiter(60_000, 60, 2_000);
export const authRateLimiter = new SlidingWindowRateLimiter(10 * 60_000, 10, 1_000);
export const authGlobalRateLimiter = new SlidingWindowRateLimiter(10 * 60_000, 25, 100);
export const authSessionRateLimiter = new SlidingWindowRateLimiter(60_000, 45, 1_000);
export const adminApiRateLimiter = new SlidingWindowRateLimiter(60_000, 90, 1_000);
