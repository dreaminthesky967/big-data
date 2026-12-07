/**
 * Endpoint Terpisah Khusus Role Admin (Protected Audit Logs & Security Telemetry): `/api/admin-logs`
 *
 * Dilindungi penuh oleh RBAC Guard berbasis HttpOnly Cookie (`sharedAuthService.authenticateRequest`),
 * CSRF Same-Origin Guard untuk POST, validasi whitelist ketat, dan Rate Limiter.
 */

import {
  adminApiRateLimiter,
  HttpSecurityHelper,
  sharedAuditVault,
  sharedAuthService,
  sharedDatamartStore,
} from "./_lib/securityCore.js";

class AdminAuditLogsController {
  static ALLOWED_STATUSES = new Set(["ALL", "OK", "WARN", "BLOCKED"]);
  static ALLOWED_CATEGORIES = new Set([
    "ALL",
    "AUTH",
    "RBAC",
    "INTEGRITY",
    "PII_GOVERNANCE",
    "API_ACCESS",
    "API_GUARD",
    "SANITIZATION",
    "RATE_LIMIT",
    "BRUTE_FORCE_GUARD",
    "EXPORT",
  ]);

  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   */
  async handle(req, res) {
    const clientIp = HttpSecurityHelper.extractClientIp(req);
    const method = (req.method || "GET").toUpperCase();

    const baseHeaders = {
      "Cache-Control": "no-store, no-cache, must-revalidate, private",
      Pragma: "no-cache",
      "X-API-Scope": "admin-protected-logs",
    };

    try {
      const rate = adminApiRateLimiter.check(`admin:${clientIp}`);
      if (!rate.allowed) {
        HttpSecurityHelper.sendJson(
          res,
          429,
          { error: "Batas laju API Admin tercapai. Tunggu beberapa saat." },
          { ...baseHeaders, "Retry-After": 60 }
        );
        return;
      }

      if (!sharedAuthService.isConfigured()) {
        HttpSecurityHelper.sendJson(
          res,
          503,
          { error: "Konfigurasi keamanan server belum lengkap." },
          baseHeaders
        );
        return;
      }

      // RBAC GATE: Wajib memiliki sesi Admin bertanda tangan HMAC-SHA256 dalam HttpOnly Cookie
      const adminSession = sharedAuthService.authenticateRequest(req);
      if (!adminSession) {
        sharedAuditVault.record({
          actor: "unauthorized/viewer",
          clientIp,
          endpoint: "/api/admin-logs",
          method,
          category: "RBAC",
          status: "BLOCKED",
          detail: "Akses tanpa otorisasi Admin ke endpoint terpisah /api/admin-logs ditolak (HTTP 401).",
        });
        HttpSecurityHelper.sendJson(
          res,
          401,
          {
            error: "Akses Ditolak (401 Unauthorized). Endpoint /api/admin-logs khusus untuk Role Admin.",
            requiredRole: "admin",
          },
          baseHeaders
        );
        return;
      }

      sharedAuditVault.metrics.adminApiHits += 1;

      // 1. GET /api/admin-logs -> Ambil daftar log audit & telemetri keamanan server
      if (method === "GET") {
        const parsedUrl = new URL(req.url || "/api/admin-logs", "http://localhost");
        const rawStatus = (parsedUrl.searchParams.get("status") || "ALL").toUpperCase();
        const rawCategory = (parsedUrl.searchParams.get("category") || "ALL").toUpperCase();
        const rawSearch = HttpSecurityHelper.sanitizeLogText(
          parsedUrl.searchParams.get("q") || "",
          64
        );
        const rawLimit = Number(parsedUrl.searchParams.get("limit") || "120");

        const safeStatus = AdminAuditLogsController.ALLOWED_STATUSES.has(rawStatus)
          ? rawStatus
          : "ALL";
        const safeCategory = AdminAuditLogsController.ALLOWED_CATEGORIES.has(rawCategory)
          ? rawCategory
          : "ALL";

        const result = sharedAuditVault.query({
          status: safeStatus,
          category: safeCategory,
          search: rawSearch,
          limit: rawLimit,
        });

        const bundle = sharedDatamartStore.load();

        HttpSecurityHelper.sendJson(
          res,
          200,
          {
            roleVerified: "admin",
            adminUser: adminSession.sub,
            sessionExpiresAtIso: new Date(adminSession.exp * 1000).toISOString(),
            apiSeparation: {
              publicDataEndpoint: "/api/datamart (Read-Only, De-Identified)",
              authEndpoint: "/api/admin-auth (scrypt + HMAC-SHA256 + HttpOnly Cookie + CSRF Guard)",
              adminLogsEndpoint: "/api/admin-logs (RBAC Admin-Only, Isolated Private Store)",
            },
            serverIntegrity: {
              verified: bundle.verified,
              datamartSha256: bundle.sha256,
              rawSourceSha256: bundle.manifestObj?.rawSourceSha256 || "",
              datamartSizeKB: Math.round((bundle.rawBytes.byteLength / 1024) * 100) / 100,
            },
            ...result,
          },
          baseHeaders
        );
        return;
      }

      // 2. POST /api/admin-logs -> Tindakan audit Admin (dilindungi CSRF/Origin Guard)
      if (method === "POST") {
        const csrfCheck = HttpSecurityHelper.validateCsrfAndOrigin(req);
        if (!csrfCheck.ok) {
          sharedAuditVault.record({
            actor: adminSession.sub,
            clientIp,
            endpoint: "/api/admin-logs",
            method: "POST",
            category: "API_GUARD",
            status: "BLOCKED",
            detail: `Permintaan POST Admin ditolak CSRF Guard: ${csrfCheck.reason}`,
          });
          HttpSecurityHelper.sendJson(
            res,
            403,
            { error: "Permintaan ditolak oleh kebijakan Same-Origin." },
            baseHeaders
          );
          return;
        }

        let body;
        try {
          body = await HttpSecurityHelper.readSafeJsonBody(req);
        } catch (err) {
          HttpSecurityHelper.sendJson(
            res,
            400,
            { error: err instanceof Error ? err.message : "Payload tidak valid." },
            baseHeaders
          );
          return;
        }

        const action = typeof body.action === "string" ? body.action.trim() : "";

        if (action === "RESCAN_SERVER_INTEGRITY") {
          const refreshed = sharedDatamartStore.load(true);
          const created = sharedAuditVault.record({
            actor: adminSession.sub,
            clientIp,
            endpoint: "/api/admin-logs",
            method: "POST",
            category: "INTEGRITY",
            status: refreshed.verified ? "OK" : "BLOCKED",
            detail: `Pemindaian ulang SHA-256 disk server dipicu oleh Admin: ${refreshed.sha256.slice(0, 20)}... (Valid=${refreshed.verified}).`,
          });
          HttpSecurityHelper.sendJson(
            res,
            200,
            { ok: true, event: created, sha256: refreshed.sha256, verified: refreshed.verified },
            baseHeaders
          );
          return;
        }

        if (action === "RECORD_ADMIN_EVENT") {
          const requestedCategory =
            typeof body.category === "string" ? body.category.trim().toUpperCase() : "EXPORT";
          const safeCategory =
            requestedCategory !== "ALL" &&
            AdminAuditLogsController.ALLOWED_CATEGORIES.has(requestedCategory)
              ? requestedCategory
              : "EXPORT";
          const status =
            body.status === "WARN" || body.status === "BLOCKED" ? body.status : "OK";
          const detail =
            typeof body.detail === "string" && body.detail.trim()
              ? HttpSecurityHelper.sanitizeLogText(body.detail, 240)
              : "Aktivitas tercatat dari panel Admin.";

          const created = sharedAuditVault.record({
            actor: adminSession.sub,
            clientIp,
            endpoint: "/api/admin-logs",
            method: "POST",
            category: safeCategory,
            status,
            detail,
          });
          HttpSecurityHelper.sendJson(res, 201, { ok: true, event: created }, baseHeaders);
          return;
        }

        HttpSecurityHelper.sendJson(
          res,
          400,
          { error: "Tindakan POST tidak dikenali." },
          baseHeaders
        );
        return;
      }

      HttpSecurityHelper.sendJson(
        res,
        405,
        { error: "Method Not Allowed." },
        { ...baseHeaders, Allow: "GET, POST" }
      );
    } catch {
      HttpSecurityHelper.sendJson(
        res,
        500,
        { error: "Terjadi kesalahan internal saat memproses log audit." },
        baseHeaders
      );
    }
  }
}

const logsController = new AdminAuditLogsController();

/**
 * @param {import('node:http').IncomingMessage} req
 * @param {import('node:http').ServerResponse} res
 */
export default async function handler(req, res) {
  await logsController.handle(req, res);
}
