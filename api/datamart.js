/**
 * Endpoint Publik Analitik: `/api/datamart`
 *
 * Terpisah sepenuhnya dari endpoint autentikasi (`/api/admin-auth`) dan log audit (`/api/admin-logs`).
 * Hanya melayani pembacaan data agregat OLAP publik yang telah di-deidentifikasi (Read-Only).
 */

import {
  HttpSecurityHelper,
  publicRateLimiter,
  sharedAuditVault,
  sharedDatamartStore,
} from "./_lib/securityCore.js";

class PublicDatamartController {
  static ALLOWED_METHODS = new Set(["GET", "HEAD"]);
  static ALLOWED_MODES = new Set(["datamart", "manifest", "health"]);
  static ALLOWED_QUERY_KEYS = new Set(["mode"]);

  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   */
  handle(req, res) {
    const clientIp = HttpSecurityHelper.extractClientIp(req);
    const rate = publicRateLimiter.check(clientIp);

    const rateHeaders = {
      "X-RateLimit-Limit": publicRateLimiter.maxRequests,
      "X-RateLimit-Remaining": rate.remaining,
      "X-RateLimit-Reset": rate.resetEpochSec,
      "X-API-Scope": "public-analytics-readonly",
    };

    try {
      if (!rate.allowed) {
        sharedAuditVault.record({
          actor: "public/viewer",
          clientIp,
          endpoint: "/api/datamart",
          method: req.method || "GET",
          category: "RATE_LIMIT",
          status: "BLOCKED",
          detail: "Batas laju request endpoint publik terlampaui (429 Too Many Requests).",
        });
        HttpSecurityHelper.sendJson(
          res,
          429,
          { error: "Terlalu banyak permintaan. Coba kembali dalam 1 menit." },
          { ...rateHeaders, "Retry-After": 60 }
        );
        return;
      }

      const method = (req.method || "GET").toUpperCase();
      if (!PublicDatamartController.ALLOWED_METHODS.has(method)) {
        sharedAuditVault.record({
          actor: "public/viewer",
          clientIp,
          endpoint: "/api/datamart",
          method,
          category: "API_GUARD",
          status: "BLOCKED",
          detail: `Metode HTTP '${HttpSecurityHelper.sanitizeLogText(method, 12)}' ditolak pada endpoint Read-Only /api/datamart.`,
        });
        HttpSecurityHelper.sendJson(
          res,
          405,
          { error: "Method Not Allowed. Hanya GET dan HEAD yang diizinkan." },
          { ...rateHeaders, Allow: "GET, HEAD" }
        );
        return;
      }

      const rawUrl = req.url || "/api/datamart";
      if (rawUrl.length > 256) {
        HttpSecurityHelper.sendJson(res, 414, { error: "URI terlalu panjang." }, rateHeaders);
        return;
      }

      const parsedUrl = new URL(rawUrl, "http://localhost");
      for (const key of parsedUrl.searchParams.keys()) {
        if (!PublicDatamartController.ALLOWED_QUERY_KEYS.has(key)) {
          const safeKey = HttpSecurityHelper.sanitizeLogText(key, 32);
          sharedAuditVault.record({
            actor: "public/viewer",
            clientIp,
            endpoint: "/api/datamart",
            method,
            category: "SANITIZATION",
            status: "BLOCKED",
            detail: `Parameter query liar '${safeKey}' diblokir oleh whitelist /api/datamart.`,
          });
          HttpSecurityHelper.sendJson(
            res,
            400,
            { error: "Parameter query tidak diizinkan." },
            rateHeaders
          );
          return;
        }
      }

      const mode = parsedUrl.searchParams.get("mode") || "datamart";
      if (!PublicDatamartController.ALLOWED_MODES.has(mode)) {
        sharedAuditVault.record({
          actor: "public/viewer",
          clientIp,
          endpoint: "/api/datamart",
          method,
          category: "SANITIZATION",
          status: "BLOCKED",
          detail: `Nilai mode tidak sah '${HttpSecurityHelper.sanitizeLogText(mode, 32)}' ditolak pada /api/datamart.`,
        });
        HttpSecurityHelper.sendJson(
          res,
          400,
          { error: "Parameter mode harus bernilai 'datamart', 'manifest', atau 'health'." },
          rateHeaders
        );
        return;
      }

      const bundle = sharedDatamartStore.load();
      sharedAuditVault.metrics.publicApiHits += 1;

      if (mode === "datamart" && sharedAuditVault.metrics.publicApiHits <= 15) {
        sharedAuditVault.record({
          actor: "public/viewer",
          clientIp,
          endpoint: "/api/datamart",
          method,
          category: "API_ACCESS",
          status: "OK",
          detail: "Penyajian OLAP Datamart publik terverifikasi SHA-256 berhasil.",
        });
      }

      const commonHeaders = {
        ...rateHeaders,
        "X-Data-SHA256": bundle.sha256,
        "X-Security-Audit": "CIA-Triad-Verified",
      };

      if (mode === "health") {
        HttpSecurityHelper.sendJson(
          res,
          200,
          {
            status: "ok",
            scope: "public-analytics",
            integrityVerified: bundle.verified,
            datamartSizeBytes: bundle.rawBytes.byteLength,
            schemaVersion: bundle.manifestObj?.schemaVersion ?? "2.0.0",
            timestampUtc: new Date().toISOString(),
          },
          { ...commonHeaders, "Cache-Control": "no-store" }
        );
        return;
      }

      const activeHash = mode === "manifest" ? bundle.manifestSha256 : bundle.sha256;
      const etag = `"sha256-${activeHash.slice(0, 32)}"`;

      if (req.headers["if-none-match"] === etag) {
        res.statusCode = 304;
        HttpSecurityHelper.applySecurityHeaders(res, { ...commonHeaders, ETag: etag });
        res.end();
        return;
      }

      const payloadBuffer = mode === "manifest" ? bundle.manifestBytes : bundle.rawBytes;
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      HttpSecurityHelper.applySecurityHeaders(res, {
        ...commonHeaders,
        ETag: etag,
        "Cache-Control": "public, max-age=60, s-maxage=3600, stale-while-revalidate=86400",
      });
      res.end(method === "HEAD" ? undefined : payloadBuffer);
    } catch {
      sharedAuditVault.record({
        actor: "system/datamart",
        clientIp,
        endpoint: "/api/datamart",
        method: req.method || "GET",
        category: "INTEGRITY",
        status: "BLOCKED",
        detail: "Gagal memuat atau memverifikasi integritas berkas datamart.",
      });
      HttpSecurityHelper.sendJson(
        res,
        500,
        { error: "Gagal memuat data analitik. Silakan coba beberapa saat lagi." },
        rateHeaders
      );
    }
  }
}

const publicController = new PublicDatamartController();

/**
 * @param {import('node:http').IncomingMessage} req
 * @param {import('node:http').ServerResponse} res
 */
export default function handler(req, res) {
  publicController.handle(req, res);
}
