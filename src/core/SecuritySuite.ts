/**
 * SecuritySuite.ts — Kumpulan Kelas Keamanan Berlapis & Klien RBAC Admin Terpisah
 *
 * Kelas di dalam berkas ini:
 * 1. SecurityAuditLog           : Pencatat kejadian keamanan klien (immutable ring buffer)
 * 2. InputSanitizer             : Validasi whitelist dimensi, anti-XSS/pollution, anti-CSV Injection (OWASP)
 * 3. ClientRateLimiter          : Pembatas laju aksi klien
 * 4. WebCryptoIntegrityVerifier : Verifikasi hash kriptografis SHA-256 berbasis WebCrypto API
 * 5. DeepFreezeGuard            : Pengunci objek runtime (immutability guard)
 * 6. AdminSessionManager        : Mengelola autentikasi Role Admin berbasis HttpOnly Cookie (`/api/admin-auth`)
 * 7. AdminLogsApiClient         : Mengakses log audit server secara terisolasi melalui `/api/admin-logs`
 */

import type {
  AdminLogsApiResponse,
  AuthSessionState,
  DimensionCatalog,
  FilterCriteria,
  IntegrityManifest,
  IntegrityVerificationStatus,
  SecurityEventEntry,
} from "../types";

export class SecurityAuditLog {
  private readonly entries: SecurityEventEntry[] = [];
  private readonly maxEntries: number;
  private readonly listeners = new Set<() => void>();

  constructor(maxEntries = 100) {
    this.maxEntries = maxEntries;
  }

  public record(
    category: SecurityEventEntry["category"],
    status: SecurityEventEntry["status"],
    detail: string
  ): void {
    const entry: SecurityEventEntry = Object.freeze({
      timestampIso: new Date().toISOString(),
      category,
      status,
      detail,
    });
    this.entries.unshift(entry);
    if (this.entries.length > this.maxEntries) {
      this.entries.pop();
    }
    this.listeners.forEach((fn) => fn());
  }

  public getEntries(): readonly SecurityEventEntry[] {
    return [...this.entries];
  }

  public subscribe(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }
}

export class InputSanitizer {
  private static readonly FORBIDDEN_KEYS = new Set(["__proto__", "prototype", "constructor"]);
  private static readonly FORMULA_START_REGEX = /^[\s]*[=+\-@\t\r\n]/;
  private static readonly SAFE_NEGATIVE_NUMBER_REGEX = /^-\d+(\.\d+)?$/;

  private readonly auditLog: SecurityAuditLog;

  constructor(auditLog: SecurityAuditLog) {
    this.auditLog = auditLog;
  }

  public sanitizeDimensionValue(
    rawValue: string | null | undefined,
    allowedValues: readonly string[],
    fieldLabel: string
  ): string {
    if (!rawValue || rawValue === "ALL") {
      return "ALL";
    }
    const trimmed = rawValue.trim();
    if (trimmed.length > 64 || InputSanitizer.FORBIDDEN_KEYS.has(trimmed)) {
      this.auditLog.record(
        "SANITIZATION",
        "BLOCKED",
        `Input mencurigakan pada filter '${fieldLabel}' ditolak dan direset ke ALL.`
      );
      return "ALL";
    }
    if (allowedValues.includes(trimmed)) {
      return trimmed;
    }
    this.auditLog.record(
      "SANITIZATION",
      "WARN",
      `Nilai filter tidak dikenal pada '${fieldLabel}' diabaikan (whitelist enforcement).`
    );
    return "ALL";
  }

  public parseSafeUrlCriteria(search: string, catalog: DimensionCatalog): FilterCriteria {
    const params = new URLSearchParams(search.slice(0, 512));
    return Object.freeze({
      gradeDashboard: this.sanitizeDimensionValue(
        params.get("grade"),
        catalog.dashboardGrades,
        "Kategori Nilai"
      ),
      attendanceGroup: this.sanitizeDimensionValue(
        params.get("att"),
        catalog.attendanceGroups,
        "Kelompok Kehadiran"
      ),
      participationLevel: this.sanitizeDimensionValue(
        params.get("part"),
        catalog.participationLevels,
        "Partisipasi Kelas"
      ),
      studyHoursGroup: this.sanitizeDimensionValue(
        params.get("study"),
        catalog.studyHoursGroups,
        "Jam Belajar Mandiri"
      ),
    });
  }

  public sanitizeCsvCell(value: string | number | boolean | null | undefined): string {
    if (value === null || value === undefined) {
      return "";
    }
    if (typeof value === "number") {
      return Number.isFinite(value) ? String(value) : "0";
    }
    if (typeof value === "boolean") {
      return value ? "TRUE" : "FALSE";
    }

    let text = String(value);
    const trimmed = text.trim();
    if (
      InputSanitizer.FORMULA_START_REGEX.test(text) &&
      !InputSanitizer.SAFE_NEGATIVE_NUMBER_REGEX.test(trimmed)
    ) {
      text = `'${text}`;
      this.auditLog.record(
        "SANITIZATION",
        "WARN",
        "Karakter awal formula pada sel CSV dinetralkan (OWASP CSV Injection Guard)."
      );
    }

    if (/[",\n\r]/.test(text)) {
      return `"${text.replace(/"/g, '""')}"`;
    }
    return text;
  }

  public static sanitizeFileName(rawName: string): string {
    return rawName
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .slice(0, 80);
  }
}

export class ClientRateLimiter {
  private readonly windows = new Map<string, number[]>();
  private readonly auditLog: SecurityAuditLog;

  constructor(auditLog: SecurityAuditLog) {
    this.auditLog = auditLog;
  }

  public allowAction(actionKey: string, maxCalls = 10, windowMs = 30_000): boolean {
    const now = Date.now();
    const recent = (this.windows.get(actionKey) ?? []).filter((ts) => now - ts < windowMs);
    if (recent.length >= maxCalls) {
      this.auditLog.record(
        "RATE_LIMIT",
        "BLOCKED",
        `Aksi '${actionKey}' dibatasi sementara (maksimum ${maxCalls} kali / ${windowMs / 1000}s).`
      );
      this.windows.set(actionKey, recent);
      return false;
    }
    recent.push(now);
    this.windows.set(actionKey, recent);
    return true;
  }
}

export class WebCryptoIntegrityVerifier {
  private readonly auditLog: SecurityAuditLog;

  constructor(auditLog: SecurityAuditLog) {
    this.auditLog = auditLog;
  }

  public async computeSha256Hex(buffer: ArrayBuffer): Promise<string> {
    if (!globalThis.crypto?.subtle) {
      throw new Error("WebCrypto SubtleCrypto tidak tersedia pada konteks browser ini.");
    }
    const hashBuffer = await globalThis.crypto.subtle.digest("SHA-256", buffer);
    const bytes = new Uint8Array(hashBuffer);
    let hex = "";
    for (let i = 0; i < bytes.length; i += 1) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    return hex;
  }

  public async verifyDatamartBuffer(params: {
    datamartBuffer: ArrayBuffer;
    manifest: IntegrityManifest;
    sourceChannel: IntegrityVerificationStatus["sourceChannel"];
    serverHeaderSha256: string | null;
    rateLimitRemaining: string | null;
  }): Promise<IntegrityVerificationStatus> {
    const computedSha256 = await this.computeSha256Hex(params.datamartBuffer);
    const expectedManifestSha256 =
      params.manifest.artifacts["dashboard_datamart.json"]?.sha256 ?? "";

    const matchesManifest =
      expectedManifestSha256.length === 64 && computedSha256 === expectedManifestSha256;
    const matchesHeader =
      !params.serverHeaderSha256 || params.serverHeaderSha256 === computedSha256;
    const verified = matchesManifest && matchesHeader;

    const status: IntegrityVerificationStatus = Object.freeze({
      verified,
      sourceChannel: params.sourceChannel,
      computedSha256,
      expectedManifestSha256,
      serverHeaderSha256: params.serverHeaderSha256,
      rawDatasetSha256: params.manifest.rawSourceSha256,
      verifiedAtIso: new Date().toISOString(),
      payloadSizeKB: Math.round((params.datamartBuffer.byteLength / 1024) * 100) / 100,
      rateLimitRemaining: params.rateLimitRemaining,
    });

    if (verified) {
      this.auditLog.record(
        "INTEGRITY",
        "OK",
        `Verifikasi SHA-256 sukses melalui ${params.sourceChannel} (${computedSha256.slice(0, 16)}...).`
      );
    } else {
      this.auditLog.record(
        "INTEGRITY",
        "BLOCKED",
        "Ketidakcocokan checksum SHA-256 terdeteksi antara payload datamart dan manifest!"
      );
    }
    return status;
  }
}

export class DeepFreezeGuard {
  public static freeze<T>(target: T): Readonly<T> {
    if (target === null || typeof target !== "object" || Object.isFrozen(target)) {
      return target;
    }
    Object.freeze(target);
    for (const key of Object.keys(target as Record<string, unknown>)) {
      const child = (target as Record<string, unknown>)[key];
      if (child !== null && typeof child === "object" && !Object.isFrozen(child)) {
        DeepFreezeGuard.freeze(child);
      }
    }
    return target;
  }
}

export class AdminSessionManager {
  private session: AuthSessionState = Object.freeze({
    authenticated: false,
    role: "viewer",
    user: {
      username: "guest.viewer",
      displayName: "Pengunjung Akademik",
      roleLabel: "Viewer (Publik)",
    },
    expiresAtIso: null,
  });

  private readonly auditLog: SecurityAuditLog;
  private readonly listeners = new Set<(state: AuthSessionState) => void>();

  constructor(auditLog: SecurityAuditLog) {
    this.auditLog = auditLog;
  }

  public getSession(): AuthSessionState {
    return this.session;
  }

  public isAdmin(): boolean {
    return this.session.authenticated && this.session.role === "admin";
  }

  public subscribe(listener: (state: AuthSessionState) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  public async restoreSession(): Promise<AuthSessionState> {
    try {
      const res = await fetch("/api/admin-auth", {
        method: "GET",
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      });
      if (res.ok) {
        const data = (await res.json()) as Partial<AuthSessionState>;
        if (data.authenticated && data.role === "admin" && data.user) {
          this.setSession({
            authenticated: true,
            role: "admin",
            user: data.user,
            expiresAtIso: data.expiresAtIso ?? null,
          });
        }
      }
    } catch {
      // Tetap pada mode Viewer bila offline / static preview murni
    }
    return this.session;
  }

  public async login(username: string, password: string): Promise<{ ok: boolean; error?: string }> {
    try {
      const res = await fetch("/api/admin-auth", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-Requested-With": "XMLHttpRequest",
        },
        body: JSON.stringify({ username: username.trim(), password }),
      });

      const body = (await res.json()) as {
        authenticated?: boolean;
        role?: "admin";
        user?: AuthSessionState["user"];
        expiresAtIso?: string;
        error?: string;
      };

      if (!res.ok || !body.authenticated || body.role !== "admin" || !body.user) {
        const errMsg = body.error ?? "Login gagal. Periksa kembali kredensial Anda.";
        this.auditLog.record("AUTH", "BLOCKED", `Gagal login Role Admin: ${errMsg}`);
        return { ok: false, error: errMsg };
      }

      this.setSession({
        authenticated: true,
        role: "admin",
        user: body.user,
        expiresAtIso: body.expiresAtIso ?? null,
      });
      this.auditLog.record(
        "AUTH",
        "OK",
        `Login Role Admin berhasil sebagai '${body.user.username}' dengan sesi HttpOnly Cookie.`
      );
      return { ok: true };
    } catch {
      return { ok: false, error: "Layanan autentikasi tidak dapat dihubungi saat ini." };
    }
  }

  public async logout(): Promise<void> {
    try {
      await fetch("/api/admin-auth", {
        method: "DELETE",
        credentials: "same-origin",
        headers: {
          Accept: "application/json",
          "X-Requested-With": "XMLHttpRequest",
        },
      });
    } catch {
      // Lanjutkan pembersihan state klien meskipun jaringan terputus
    }
    this.setSession({
      authenticated: false,
      role: "viewer",
      user: {
        username: "guest.viewer",
        displayName: "Pengunjung Akademik",
        roleLabel: "Viewer (Publik)",
      },
      expiresAtIso: null,
    });
    this.auditLog.record("AUTH", "OK", "Keluar dari Role Admin; hak akses kembali ke Viewer.");
  }

  private setSession(next: AuthSessionState): void {
    this.session = Object.freeze(next);
    this.listeners.forEach((fn) => fn(this.session));
  }
}

export class AdminLogsApiClient {
  private readonly sessionManager: AdminSessionManager;
  private readonly auditLog: SecurityAuditLog;

  constructor(sessionManager: AdminSessionManager, auditLog: SecurityAuditLog) {
    this.sessionManager = sessionManager;
    this.auditLog = auditLog;
  }

  public async fetchLogs(filters?: {
    status?: string;
    category?: string;
    search?: string;
  }): Promise<AdminLogsApiResponse> {
    if (!this.sessionManager.isAdmin()) {
      this.auditLog.record(
        "RBAC",
        "BLOCKED",
        "Permintaan dibatalkan di klien: Role aktif bukan Admin."
      );
      throw new Error("Akses membutuhkan otorisasi Role Admin.");
    }

    const params = new URLSearchParams();
    if (filters?.status && filters.status !== "ALL") params.set("status", filters.status);
    if (filters?.category && filters.category !== "ALL") params.set("category", filters.category);
    if (filters?.search) params.set("q", filters.search.slice(0, 64));

    const qs = params.toString();
    const url = qs ? `/api/admin-logs?${qs}` : "/api/admin-logs";

    const res = await fetch(url, {
      method: "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    });

    if (res.status === 401 || res.status === 403) {
      await this.sessionManager.logout();
      throw new Error("Sesi Admin berakhir atau tidak sah (HTTP 401). Silakan login kembali.");
    }

    if (!res.ok) {
      throw new Error(`Gagal memuat log dari /api/admin-logs (HTTP ${res.status}).`);
    }

    return (await res.json()) as AdminLogsApiResponse;
  }

  public async triggerServerIntegrityRescan(): Promise<{ sha256: string; verified: boolean }> {
    const res = await fetch("/api/admin-logs", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        "X-Requested-With": "XMLHttpRequest",
      },
      body: JSON.stringify({ action: "RESCAN_SERVER_INTEGRITY" }),
    });
    if (res.status === 401 || res.status === 403) {
      await this.sessionManager.logout();
      throw new Error("Sesi Admin tidak sah atau berakhir. Silakan login kembali.");
    }
    if (!res.ok) {
      throw new Error(`Pemindaian ulang server gagal (HTTP ${res.status}).`);
    }
    return (await res.json()) as { sha256: string; verified: boolean };
  }

  /**
   * Simulasi uji isolasi RBAC tanpa kredensial untuk membuktikan bahwa
   * endpoint `/api/admin-logs` menolak akses publik dengan HTTP 401.
   */
  public async simulateUnauthenticatedProbe(): Promise<{ status: number; blocked: boolean }> {
    const res = await fetch("/api/admin-logs", {
      method: "GET",
      credentials: "omit",
      headers: { Accept: "application/json" },
    });
    return {
      status: res.status,
      blocked: res.status === 401 || res.status === 403,
    };
  }
}
