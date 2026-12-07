/**
 * Endpoint Terpisah Autentikasi & Sesi Role Admin: `/api/admin-auth`
 *
 * Mengelola siklus hidup sesi Role Admin menggunakan HMAC-SHA256 Stateless Token
 * eksklusif di dalam HttpOnly Cookie (`SameSite=Strict`), verifikasi `scrypt` + `timingSafeEqual`,
 * proteksi CSRF Same-Origin, revokasi `jti` saat logout, dan Brute-Force Rate Limiting.
 */

import {
  authGlobalRateLimiter,
  authRateLimiter,
  authSessionRateLimiter,
  HttpSecurityHelper,
  sharedAuditVault,
  sharedAuthService,
} from "./_lib/securityCore.js";

class AdminAuthenticationController {
  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   */
  async handle(req, res) {
    const method = (req.method || "GET").toUpperCase();
    const clientIp = HttpSecurityHelper.extractClientIp(req);
    const isSecure = HttpSecurityHelper.isSecureRequest(req);

    const noCacheHeaders = {
      "Cache-Control": "no-store, no-cache, must-revalidate, private",
      Pragma: "no-cache",
      "X-API-Scope": "admin-authentication",
    };

    try {
      // 1. GET /api/admin-auth -> Cek status sesi aktif saat ini (Viewer vs Admin)
      if (method === "GET") {
        const sessionRate = authSessionRateLimiter.check(`session:${clientIp}`);
        if (!sessionRate.allowed) {
          HttpSecurityHelper.sendJson(
            res,
            429,
            { error: "Terlalu banyak permintaan pemeriksaan sesi. Coba sebentar lagi." },
            { ...noCacheHeaders, "Retry-After": 60 }
          );
          return;
        }

        const session = sharedAuthService.authenticateRequest(req);
        if (!session) {
          HttpSecurityHelper.sendJson(
            res,
            200,
            {
              authenticated: false,
              role: "viewer",
              user: {
                username: "guest.viewer",
                displayName: "Pengunjung Akademik",
                roleLabel: "Viewer (Publik)",
              },
            },
            noCacheHeaders
          );
          return;
        }

        HttpSecurityHelper.sendJson(
          res,
          200,
          {
            authenticated: true,
            role: "admin",
            user: {
              username: session.sub,
              displayName: session.name,
              roleLabel: "Administrator Sistem",
            },
            expiresAtIso: new Date(session.exp * 1000).toISOString(),
          },
          noCacheHeaders
        );
        return;
      }

      // 2. POST /api/admin-auth -> Login Role Admin
      if (method === "POST") {
        const csrfCheck = HttpSecurityHelper.validateCsrfAndOrigin(req);
        if (!csrfCheck.ok) {
          sharedAuditVault.record({
            actor: "unauthenticated",
            clientIp,
            endpoint: "/api/admin-auth",
            method: "POST",
            category: "API_GUARD",
            status: "BLOCKED",
            detail: `Permintaan login ditolak oleh CSRF/Origin Guard: ${csrfCheck.reason}`,
          });
          HttpSecurityHelper.sendJson(
            res,
            403,
            { error: "Permintaan ditolak oleh kebijakan keamanan asal (Same-Origin)." },
            noCacheHeaders
          );
          return;
        }

        if (!sharedAuthService.isConfigured()) {
          HttpSecurityHelper.sendJson(
            res,
            503,
            { error: "Layanan autentikasi belum dikonfigurasi pada environment server." },
            noCacheHeaders
          );
          return;
        }

        const ipRate = authRateLimiter.check(`login:${clientIp}`);
        const globalRate = authGlobalRateLimiter.check("login:global");
        if (!ipRate.allowed || !globalRate.allowed) {
          sharedAuditVault.record({
            actor: "unauthenticated",
            clientIp,
            endpoint: "/api/admin-auth",
            method: "POST",
            category: "BRUTE_FORCE_GUARD",
            status: "BLOCKED",
            detail: "Percobaan login berulang melampaui batas keamanan sementara.",
          });
          HttpSecurityHelper.sendJson(
            res,
            429,
            {
              error: "Terlalu banyak percobaan login. Silakan tunggu beberapa menit sebelum mencoba lagi.",
            },
            { ...noCacheHeaders, "Retry-After": 600 }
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
            { error: err instanceof Error ? err.message : "Permintaan tidak valid." },
            noCacheHeaders
          );
          return;
        }

        const username = typeof body.username === "string" ? body.username.trim() : "";
        const password = typeof body.password === "string" ? body.password : "";

        if (!username || !password || username.length > 64 || password.length > 128) {
          HttpSecurityHelper.sendJson(
            res,
            400,
            { error: "Username dan password wajib diisi dengan format yang valid." },
            noCacheHeaders
          );
          return;
        }

        const valid = sharedAuthService.verifyCredentials(username, password);
        if (!valid) {
          sharedAuditVault.metrics.authFailureCount += 1;
          sharedAuditVault.record({
            actor: HttpSecurityHelper.sanitizeLogText(username, 32) || "unknown",
            clientIp,
            endpoint: "/api/admin-auth",
            method: "POST",
            category: "AUTH",
            status: "BLOCKED",
            detail: "Autentikasi gagal: kredensial ditolak oleh verifikasi waktu-konstan.",
          });
          HttpSecurityHelper.sendJson(
            res,
            401,
            { error: "Username atau password tidak valid." },
            noCacheHeaders
          );
          return;
        }

        const issued = sharedAuthService.issueAdminToken();
        sharedAuditVault.metrics.authSuccessCount += 1;
        sharedAuditVault.record({
          actor: issued.payload.sub,
          clientIp,
          endpoint: "/api/admin-auth",
          method: "POST",
          category: "AUTH",
          status: "OK",
          detail: `Login Role Admin berhasil (Sesi HttpOnly aktif hingga ${issued.expiresAtIso.slice(11, 19)} UTC).`,
        });

        HttpSecurityHelper.sendJson(
          res,
          200,
          {
            authenticated: true,
            role: "admin",
            user: {
              username: issued.payload.sub,
              displayName: issued.payload.name,
              roleLabel: "Administrator Sistem",
            },
            expiresAtIso: issued.expiresAtIso,
          },
          {
            ...noCacheHeaders,
            "Set-Cookie": sharedAuthService.buildSessionCookie(issued.token, isSecure),
          }
        );
        return;
      }

      // 3. DELETE /api/admin-auth -> Logout Role Admin, Cabut JTI, & Hapus HttpOnly Cookie
      if (method === "DELETE") {
        const logoutRate = authSessionRateLimiter.check(`logout:${clientIp}`);
        if (!logoutRate.allowed) {
          HttpSecurityHelper.sendJson(
            res,
            429,
            { error: "Terlalu banyak permintaan. Coba sebentar lagi." },
            { ...noCacheHeaders, "Retry-After": 60 }
          );
          return;
        }

        const csrfCheck = HttpSecurityHelper.validateCsrfAndOrigin(req);
        if (!csrfCheck.ok) {
          HttpSecurityHelper.sendJson(
            res,
            403,
            { error: "Permintaan logout ditolak oleh kebijakan Same-Origin." },
            noCacheHeaders
          );
          return;
        }

        const existing = sharedAuthService.authenticateRequest(req);
        if (existing) {
          sharedAuthService.revokeToken(existing.jti, existing.exp);
          sharedAuditVault.record({
            actor: existing.sub,
            clientIp,
            endpoint: "/api/admin-auth",
            method: "DELETE",
            category: "AUTH",
            status: "OK",
            detail: "Sesi Role Admin diakhiri secara aman (token dicabut & cookie dihapus).",
          });
        }

        HttpSecurityHelper.sendJson(
          res,
          200,
          { authenticated: false, role: "viewer", message: "Berhasil keluar dari sesi Admin." },
          {
            ...noCacheHeaders,
            "Set-Cookie": sharedAuthService.buildLogoutCookie(isSecure),
          }
        );
        return;
      }

      HttpSecurityHelper.sendJson(
        res,
        405,
        { error: "Method Not Allowed." },
        { ...noCacheHeaders, Allow: "GET, POST, DELETE" }
      );
    } catch {
      HttpSecurityHelper.sendJson(
        res,
        500,
        { error: "Terjadi kesalahan internal pada layanan autentikasi." },
        noCacheHeaders
      );
    }
  }
}

const authController = new AdminAuthenticationController();

/**
 * @param {import('node:http').IncomingMessage} req
 * @param {import('node:http').ServerResponse} res
 */
export default async function handler(req, res) {
  await authController.handle(req, res);
}
