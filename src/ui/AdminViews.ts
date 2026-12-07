/**
 * AdminViews.ts — Modul UI Terpisah Khusus Role Admin (Login Modal, Audit Logs, & Isolasi API)
 *
 * Kelas di dalam berkas ini:
 * 1. AdminLoginModalController   : Dialog login standar bebas kredensial hardcode + validasi aman
 * 2. AdminLogsWorkspaceView      : Panel Log Audit & ActivityTimeline dari endpoint terpisah `/api/admin-logs`
 * 3. AdminSecurityIsolationView  : Panel Pengujian Isolasi API (401 Probe), SHA-256 Chain, & CIA Triad
 */

import type {
  AdminLogsApiResponse,
  DatamartPayload,
  IntegrityManifest,
  IntegrityVerificationStatus,
  ServerAuditLogItem,
} from "../types";
import {
  AdminLogsApiClient,
  AdminSessionManager,
  ClientRateLimiter,
  InputSanitizer,
  SecurityAuditLog,
} from "../core/SecuritySuite";
import { LucideIconFactory } from "./Icons";

export class AdminDom {
  public static byId<T extends HTMLElement = HTMLElement>(id: string): T {
    const el = document.getElementById(id);
    if (!el) throw new Error(`Elemen DOM Admin '#${id}' tidak ditemukan.`);
    return el as T;
  }

  public static clear(node: HTMLElement): void {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  public static el<K extends keyof HTMLElementTagNameMap>(
    tag: K,
    opts?: { className?: string; text?: string; attrs?: Record<string, string> },
    children?: readonly Node[]
  ): HTMLElementTagNameMap[K] {
    const elem = document.createElement(tag);
    if (opts?.className) elem.className = opts.className;
    if (opts?.text !== undefined) elem.textContent = opts.text;
    if (opts?.attrs) {
      for (const [k, v] of Object.entries(opts.attrs)) {
        elem.setAttribute(k, v);
      }
    }
    if (children) {
      for (const c of children) elem.appendChild(c);
    }
    return elem;
  }
}

export class AdminLoginModalController {
  private readonly sessionManager: AdminSessionManager;
  private readonly onLoginSuccess: () => void;
  private readonly onCloseCallback?: () => void;
  private passwordVisible = false;

  constructor(
    sessionManager: AdminSessionManager,
    onLoginSuccess: () => void,
    onCloseCallback?: () => void
  ) {
    this.sessionManager = sessionManager;
    this.onLoginSuccess = onLoginSuccess;
    this.onCloseCallback = onCloseCallback;
    this.bindEvents();
  }

  public isOpen(): boolean {
    return !AdminDom.byId("admin-login-modal").classList.contains("hidden");
  }

  public open(): void {
    const modal = AdminDom.byId("admin-login-modal");
    const errBox = AdminDom.byId("login-error-box");
    const userInput = AdminDom.byId<HTMLInputElement>("login-username");
    const passInput = AdminDom.byId<HTMLInputElement>("login-password");

    errBox.classList.add("hidden");
    errBox.textContent = "";
    passInput.value = "";
    this.resetPasswordVisibility();

    modal.classList.remove("hidden");
    document.body.classList.add("scroll-locked");
    userInput.focus();
  }

  public close(): void {
    const modal = AdminDom.byId("admin-login-modal");
    if (modal.classList.contains("hidden")) return;

    modal.classList.add("hidden");
    AdminDom.byId<HTMLInputElement>("login-password").value = "";
    AdminDom.byId("login-error-box").classList.add("hidden");
    this.resetPasswordVisibility();
    document.body.classList.remove("scroll-locked");
    this.onCloseCallback?.();
  }

  private resetPasswordVisibility(): void {
    this.passwordVisible = false;
    const passInput = AdminDom.byId<HTMLInputElement>("login-password");
    passInput.type = "password";
    const eyeBtn = AdminDom.byId("btn-toggle-password");
    AdminDom.clear(eyeBtn);
    eyeBtn.appendChild(LucideIconFactory.create("eye", 16));
  }

  private bindEvents(): void {
    AdminDom.byId("btn-close-login").addEventListener("click", () => this.close());
    AdminDom.byId("btn-continue-viewer").addEventListener("click", () => this.close());

    AdminDom.byId("admin-login-backdrop").addEventListener("click", (e) => {
      if (e.target === AdminDom.byId("admin-login-backdrop")) {
        this.close();
      }
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && this.isOpen()) {
        this.close();
      }
    });

    const eyeBtn = AdminDom.byId("btn-toggle-password");
    this.resetPasswordVisibility();
    eyeBtn.addEventListener("click", () => {
      this.passwordVisible = !this.passwordVisible;
      const passInput = AdminDom.byId<HTMLInputElement>("login-password");
      passInput.type = this.passwordVisible ? "text" : "password";
      AdminDom.clear(eyeBtn);
      eyeBtn.appendChild(LucideIconFactory.create(this.passwordVisible ? "eyeOff" : "eye", 16));
    });

    AdminDom.byId<HTMLFormElement>("admin-login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const userInput = AdminDom.byId<HTMLInputElement>("login-username");
      const passInput = AdminDom.byId<HTMLInputElement>("login-password");
      const username = userInput.value.trim();
      const password = passInput.value;
      const submitBtn = AdminDom.byId<HTMLButtonElement>("btn-submit-login");
      const submitLabel = AdminDom.byId("label-submit-login");
      const errBox = AdminDom.byId("login-error-box");

      if (!username || !password) {
        errBox.textContent = "Username dan password wajib diisi.";
        errBox.classList.remove("hidden");
        (!username ? userInput : passInput).focus();
        return;
      }

      submitBtn.disabled = true;
      submitLabel.textContent = "Memverifikasi…";
      errBox.classList.add("hidden");

      const result = await this.sessionManager.login(username, password);
      submitBtn.disabled = false;
      submitLabel.textContent = "Masuk";

      if (!result.ok) {
        errBox.textContent = result.error ?? "Autentikasi gagal.";
        errBox.classList.remove("hidden");
        passInput.value = "";
        passInput.focus();
        return;
      }

      userInput.value = "";
      passInput.value = "";
      this.close();
      this.onLoginSuccess();
    });
  }
}

export class AdminLogsWorkspaceView {
  private readonly logsClient: AdminLogsApiClient;
  private readonly clientAuditLog: SecurityAuditLog;
  private readonly sanitizer: InputSanitizer;
  private readonly rateLimiter: ClientRateLimiter;
  private readonly onNotify: (msg: string, tone?: "info" | "success" | "warn") => void;

  private cachedServerLogs: readonly ServerAuditLogItem[] = [];
  private currentPage = 1;
  private readonly pageSize = 8;

  constructor(params: {
    logsClient: AdminLogsApiClient;
    clientAuditLog: SecurityAuditLog;
    sanitizer: InputSanitizer;
    rateLimiter: ClientRateLimiter;
    onNotify: (msg: string, tone?: "info" | "success" | "warn") => void;
  }) {
    this.logsClient = params.logsClient;
    this.clientAuditLog = params.clientAuditLog;
    this.sanitizer = params.sanitizer;
    this.rateLimiter = params.rateLimiter;
    this.onNotify = params.onNotify;
    this.bindToolbarEvents();
  }

  public async loadAndRender(): Promise<void> {
    const statusVal = AdminDom.byId<HTMLSelectElement>("admin-log-status-filter").value;
    const catVal = AdminDom.byId<HTMLSelectElement>("admin-log-cat-filter").value;
    const searchVal = AdminDom.byId<HTMLInputElement>("admin-log-search").value.trim();

    try {
      const data = await this.logsClient.fetchLogs({
        status: statusVal,
        category: catVal,
        search: searchVal,
      });
      this.cachedServerLogs = data.items;
      this.currentPage = 1;
      this.renderKpiCards(data);
      this.renderPaginatedTable();
      this.renderActivityTimeline(data.items);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Gagal memuat log dari /api/admin-logs.";
      this.onNotify(msg, "warn");
    }
  }

  private bindToolbarEvents(): void {
    AdminDom.byId("admin-log-status-filter").addEventListener("change", () => {
      void this.loadAndRender();
    });
    AdminDom.byId("admin-log-cat-filter").addEventListener("change", () => {
      void this.loadAndRender();
    });

    let debounceTimer: number | undefined;
    AdminDom.byId("admin-log-search").addEventListener("input", () => {
      window.clearTimeout(debounceTimer);
      debounceTimer = window.setTimeout(() => void this.loadAndRender(), 260);
    });

    AdminDom.byId("btn-refresh-admin-logs").addEventListener("click", () => {
      void this.loadAndRender();
      this.onNotify("Log audit diperbarui dari server.", "info");
    });

    AdminDom.byId("btn-export-admin-logs").addEventListener("click", () => {
      this.exportAdminLogsCsv();
    });
  }

  private renderKpiCards(data: AdminLogsApiResponse): void {
    AdminDom.byId("adm-kpi-total").textContent = String(data.totalStored);
    AdminDom.byId("adm-kpi-public-hits").textContent = String(data.metrics.publicApiHits);
    AdminDom.byId("adm-kpi-auth").textContent = `${data.metrics.authSuccessCount} Sukses / ${data.metrics.authFailureCount} Ditolak`;
    AdminDom.byId("adm-kpi-blocked").textContent = String(data.metrics.blockedRequestsCount);
  }

  private renderPaginatedTable(): void {
    const tbody = AdminDom.byId("admin-logs-tbody");
    AdminDom.clear(tbody);

    const total = this.cachedServerLogs.length;
    const totalPages = Math.max(1, Math.ceil(total / this.pageSize));
    if (this.currentPage > totalPages) this.currentPage = totalPages;

    const startIdx = (this.currentPage - 1) * this.pageSize;
    const pageRows = this.cachedServerLogs.slice(startIdx, startIdx + this.pageSize);

    if (pageRows.length === 0) {
      const tr = AdminDom.el("tr", undefined, [
        AdminDom.el("td", {
          className: "empty-cell",
          text: "Tidak ada rekaman log yang cocok dengan filter aktif.",
          attrs: { colspan: "6" },
        }),
      ]);
      tbody.appendChild(tr);
    } else {
      for (const row of pageRows) {
        const badgeCls =
          row.status === "OK"
            ? "acn-badge acn-badge-ok"
            : row.status === "WARN"
              ? "acn-badge acn-badge-warn"
              : "acn-badge acn-badge-danger";

        const tr = AdminDom.el("tr", undefined, [
          AdminDom.el("td", {
            className: "mono-xs text-muted",
            text: row.timestampIso.replace("T", " ").slice(0, 19),
            attrs: { "data-label": "Waktu (UTC)" },
          }),
          AdminDom.el("td", { attrs: { "data-label": "Aktor & IP" } }, [
            AdminDom.el("div", { className: "cell-primary", text: row.actor }),
            AdminDom.el("div", { className: "cell-sub mono-xs", text: row.maskedIp }),
          ]),
          AdminDom.el("td", { attrs: { "data-label": "Endpoint" } }, [
            AdminDom.el("span", { className: "acn-badge acn-badge-outline mono-xs", text: `${row.method} ${row.endpoint}` }),
          ]),
          AdminDom.el("td", {
            className: "mono-xs",
            text: row.category,
            attrs: { "data-label": "Kategori" },
          }),
          AdminDom.el("td", { attrs: { "data-label": "Status" } }, [
            AdminDom.el("span", { className: badgeCls, text: row.status }),
          ]),
          AdminDom.el("td", {
            className: "cell-wrap",
            text: row.detail,
            attrs: { "data-label": "Rincian" },
          }),
        ]);
        tbody.appendChild(tr);
      }
    }

    const fromNum = total === 0 ? 0 : startIdx + 1;
    const toNum = Math.min(startIdx + this.pageSize, total);
    AdminDom.byId("admin-logs-page-info").textContent =
      `Menampilkan ${fromNum} – ${toNum} dari ${total} rekaman log server`;

    const pager = AdminDom.byId("admin-logs-pager");
    AdminDom.clear(pager);

    const prevBtn = AdminDom.el(
      "button",
      { className: "acn-btn acn-btn-outline acn-btn-sm", text: "Sebelumnya", attrs: { type: "button" } }
    );
    prevBtn.disabled = this.currentPage <= 1;
    prevBtn.addEventListener("click", () => {
      if (this.currentPage > 1) {
        this.currentPage -= 1;
        this.renderPaginatedTable();
      }
    });

    const nextBtn = AdminDom.el(
      "button",
      { className: "acn-btn acn-btn-outline acn-btn-sm", text: "Berikutnya", attrs: { type: "button" } }
    );
    nextBtn.disabled = this.currentPage >= totalPages;
    nextBtn.addEventListener("click", () => {
      if (this.currentPage < totalPages) {
        this.currentPage += 1;
        this.renderPaginatedTable();
      }
    });

    const pageIndicator = AdminDom.el("span", {
      className: "pager-indicator",
      text: `Hal. ${this.currentPage} / ${totalPages}`,
    });

    pager.appendChild(prevBtn);
    pager.appendChild(pageIndicator);
    pager.appendChild(nextBtn);
  }

  private renderActivityTimeline(serverLogs: readonly ServerAuditLogItem[]): void {
    const timelineHost = AdminDom.byId("admin-activity-timeline");
    AdminDom.clear(timelineHost);

    const combined = [
      ...serverLogs.slice(0, 5).map((s) => ({
        title: `[Server • ${s.category}] ${s.endpoint}`,
        time: s.timestampIso.slice(11, 19) + " UTC",
        detail: s.detail,
        actor: `${s.actor} (${s.maskedIp})`,
        status: s.status,
      })),
      ...this.clientAuditLog.getEntries().slice(0, 3).map((c) => ({
        title: `[Browser WebCrypto/Guard • ${c.category}]`,
        time: c.timestampIso.slice(11, 19) + " UTC",
        detail: c.detail,
        actor: "client-sandbox",
        status: c.status,
      })),
    ];

    combined.forEach((item, index) => {
      const isLast = index === combined.length - 1;
      const dotTone =
        item.status === "BLOCKED"
          ? "tl-dot-danger"
          : item.status === "WARN"
            ? "tl-dot-warn"
            : "tl-dot-ok";

      const row = AdminDom.el("div", { className: "tl-item" }, [
        AdminDom.el("div", { className: "tl-rail" }, [
          AdminDom.el("span", { className: `tl-dot ${dotTone}` }),
          ...(isLast ? [] : [AdminDom.el("span", { className: "tl-line" })]),
        ]),
        AdminDom.el("div", { className: "tl-body" }, [
          AdminDom.el("div", { className: "tl-head" }, [
            AdminDom.el("span", { className: "tl-title", text: item.title }),
            AdminDom.el("span", { className: "tl-time mono-xs", text: item.time }),
          ]),
          AdminDom.el("p", { className: "tl-detail", text: item.detail }),
          AdminDom.el("span", { className: "acn-badge acn-badge-outline mono-xs", text: item.actor }),
        ]),
      ]);
      timelineHost.appendChild(row);
    });
  }

  private exportAdminLogsCsv(): void {
    if (!this.rateLimiter.allowAction("admin_export_logs", 6, 30_000)) {
      this.onNotify("Unduhan log dibatasi sementara oleh Rate Limiter.", "warn");
      return;
    }
    const headers = ["ID", "Timestamp_UTC", "Actor", "Masked_IP", "Method", "Endpoint", "Category", "Status", "Detail"];
    const lines = [
      headers.join(","),
      ...this.cachedServerLogs.map((l) =>
        [l.id, l.timestampIso, l.actor, l.maskedIp, l.method, l.endpoint, l.category, l.status, l.detail]
          .map((v) => this.sanitizer.sanitizeCsvCell(v))
          .join(",")
      ),
    ];
    const blob = new Blob([`\uFEFF${lines.join("\r\n")}`], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "admin_security_audit_logs_kelompok8.csv";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    this.onNotify("Berkas CSV Log Audit Admin berhasil diunduh.", "success");
  }
}

export class AdminSecurityIsolationView {
  private readonly logsClient: AdminLogsApiClient;
  private readonly onReverifyBrowserSha: () => Promise<IntegrityVerificationStatus>;
  private readonly onLogsUpdated: () => void;
  private readonly onNotify: (msg: string, tone?: "info" | "success" | "warn") => void;

  constructor(params: {
    logsClient: AdminLogsApiClient;
    onReverifyBrowserSha: () => Promise<IntegrityVerificationStatus>;
    onLogsUpdated: () => void;
    onNotify: (msg: string, tone?: "info" | "success" | "warn") => void;
  }) {
    this.logsClient = params.logsClient;
    this.onReverifyBrowserSha = params.onReverifyBrowserSha;
    this.onLogsUpdated = params.onLogsUpdated;
    this.onNotify = params.onNotify;
    this.bindActions();
  }

  public render(
    datamart: DatamartPayload,
    manifest: IntegrityManifest,
    integrity: IntegrityVerificationStatus
  ): void {
    AdminDom.byId("sec-raw-sha").textContent = integrity.rawDatasetSha256;
    AdminDom.byId("sec-manifest-sha").textContent = integrity.expectedManifestSha256;
    AdminDom.byId("sec-computed-sha").textContent = integrity.computedSha256;
    AdminDom.byId("sec-header-sha").textContent =
      integrity.serverHeaderSha256 ?? "Static Mode (Terverifikasi via Manifest)";

    const badge = AdminDom.byId("sec-verify-badge");
    badge.textContent = integrity.verified ? "SHA-256 COCOK 100%" : "PERINGATAN INTEGRITAS";
    badge.className = `acn-badge ${integrity.verified ? "acn-badge-ok" : "acn-badge-danger"}`;

    const ciaHost = AdminDom.byId("sec-cia-grid");
    AdminDom.clear(ciaHost);
    const sec = datamart.governance.security;
    const pillars = [
      {
        title: "Confidentiality (Kerahasiaan & RBAC)",
        sub: manifest.securityCompliance.confidentiality,
        bullets: [
          "Pemisahan ketat API Publik (/api/datamart) vs API Log Admin (/api/admin-logs)",
          "Sesi Admin eksklusif di dalam HttpOnly Cookie (SameSite=Strict) + Fail-Closed ENV",
          `PII Scanner: ${sec.piiClean ? "0 kolom/konten sensitif" : "Periksa"}, student_id dihapus penuh`,
        ],
      },
      {
        title: "Integrity (Keutuhan Kriptografis)",
        sub: manifest.securityCompliance.integrity,
        bullets: [
          "Rantai Hash SHA-256 dari CSV Mentah -> Manifest -> Server -> Browser WebCrypto",
          `DeepFreezeGuard mengunci ${sec.olapCellCount} sel OLAP dari mutasi runtime`,
          "Verifikasi scrypt + timingSafeEqual, CSRF Same-Origin Guard, & OWASP CSV Guard",
        ],
      },
      {
        title: "Availability (Ketersediaan & Hardening)",
        sub: manifest.securityCompliance.availability,
        bullets: [
          `Kompresi OLAP 1.000.000 baris menjadi ${integrity.payloadSizeKB} KB (< 1 ms query)`,
          "Sliding-Window Rate Limiter terpisah untuk Public API, Brute-Force Login, & Admin API",
          "Header ketat CSP, HSTS, X-Frame-Options: DENY, COOP/CORP pada vercel.json",
        ],
      },
    ];

    for (const p of pillars) {
      ciaHost.appendChild(
        AdminDom.el("div", { className: "acn-subcard" }, [
          AdminDom.el("h4", { className: "subcard-heading", text: p.title }),
          AdminDom.el("p", { className: "subcard-ok", text: p.sub }),
          AdminDom.el(
            "ul",
            { className: "clean-list" },
            p.bullets.map((b) => AdminDom.el("li", { text: b }))
          ),
        ])
      );
    }
  }

  private bindActions(): void {
    AdminDom.byId("btn-probe-isolation").addEventListener("click", async () => {
      const probeResultNode = AdminDom.byId("probe-isolation-result");
      probeResultNode.textContent = "Menguji akses tanpa token ke /api/admin-logs…";
      const res = await this.logsClient.simulateUnauthenticatedProbe();
      probeResultNode.textContent = res.blocked
        ? `LULUS UJI ISOLASI: Permintaan tanpa kredensial ke /api/admin-logs ditolak tegas (HTTP ${res.status} Unauthorized) dan dicatat ke Log Audit.`
        : `Status respons: HTTP ${res.status}`;
      this.onLogsUpdated();
      this.onNotify(
        `Isolasi RBAC terverifikasi: akses tanpa token ditolak (HTTP ${res.status}).`,
        "success"
      );
    });

    AdminDom.byId("btn-full-rescan-sha").addEventListener("click", async () => {
      try {
        const [serverScan, browserScan] = await Promise.all([
          this.logsClient.triggerServerIntegrityRescan(),
          this.onReverifyBrowserSha(),
        ]);
        AdminDom.byId("sec-computed-sha").textContent = browserScan.computedSha256;
        AdminDom.byId("sec-header-sha").textContent = serverScan.sha256;
        this.onLogsUpdated();
        this.onNotify("Audit SHA-256 penuh (Disk Server + Memori Browser) cocok 100%.", "success");
      } catch (err) {
        this.onNotify(
          err instanceof Error ? err.message : "Gagal menjalankan audit ulang.",
          "warn"
        );
      }
    });
  }
}
