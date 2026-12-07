/**
 * DashboardViews.ts — Arsitektur Shell, Navigasi RBAC, Adaptasi Mobile Native, & Bento Overview (`admincn` UX)
 *
 * Kelas di dalam berkas ini:
 * 1. SafeDom                        : Utilitas pembuatan elemen DOM bebas XSS (createElement + textContent)
 * 2. MobileResponsiveCoordinator    : Pengelola Bottom Tab Bar, Filter Bottom-Sheet, Gestur Swipe, & Resize Breakpoint
 * 3. OlapSegmentDatatableController : Tabel segmen OLAP berfitur pencarian, paginasi, & mode Kartu Mobile otomatis
 * 4. ExecutiveBentoView             : Halaman utama Bento Grid (`StatisticsCard`, Sparklines, Progress, Donut, R² Pills)
 * 5. DeepStatisticsView             : Halaman Analisis RM 1 (Boxplot IQR), RM 2, RM 3 (Heatmap), & Pivot Slicer
 * 6. DashboardController            : Facade utama penghubung Public Analytics & Separated Admin Role Workspace
 */

import type {
  AppRouteId,
  AuthSessionState,
  DatamartPayload,
  FilterCriteria,
  IntegrityManifest,
  IntegrityVerificationStatus,
  OlapCell,
  OutlierRecord,
  SlicedAnalyticsResult,
} from "../types";
import {
  DatamartRepository,
  FilterStateStore,
  OlapCubeEngine,
  SafeCsvExportService,
} from "../core/AnalyticsEngine";
import {
  AdminLogsApiClient,
  AdminSessionManager,
  ClientRateLimiter,
  InputSanitizer,
  SecurityAuditLog,
  WebCryptoIntegrityVerifier,
} from "../core/SecuritySuite";
import {
  AdminLoginModalController,
  AdminLogsWorkspaceView,
  AdminSecurityIsolationView,
} from "./AdminViews";
import { DashboardChartOrchestrator } from "./ChartSuite";
import { type IconName, LucideIconFactory } from "./Icons";

export class SafeDom {
  public static byId<T extends HTMLElement = HTMLElement>(id: string): T {
    const node = document.getElementById(id);
    if (!node) throw new Error(`Elemen DOM '#${id}' tidak ditemukan.`);
    return node as T;
  }

  public static clear(node: HTMLElement): void {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  public static el<K extends keyof HTMLElementTagNameMap>(
    tag: K,
    options?: {
      className?: string;
      text?: string;
      title?: string;
      attrs?: Record<string, string>;
    },
    children?: readonly Node[]
  ): HTMLElementTagNameMap[K] {
    const element = document.createElement(tag);
    if (options?.className) element.className = options.className;
    if (options?.text !== undefined) element.textContent = options.text;
    if (options?.title) element.title = options.title;
    if (options?.attrs) {
      for (const [k, v] of Object.entries(options.attrs)) {
        element.setAttribute(k, v);
      }
    }
    if (children) {
      for (const child of children) element.appendChild(child);
    }
    return element;
  }

  public static buildTable(
    headers: readonly string[],
    rows: readonly (readonly (string | number | Node)[])[],
    numericCols: ReadonlySet<number> = new Set()
  ): HTMLDivElement {
    const theadRow = SafeDom.el(
      "tr",
      undefined,
      headers.map((h, i) =>
        SafeDom.el("th", { text: h, className: numericCols.has(i) ? "num-col" : "" })
      )
    );
    const tbody = SafeDom.el(
      "tbody",
      undefined,
      rows.map((row) =>
        SafeDom.el(
          "tr",
          undefined,
          row.map((cell, i) => {
            const td = SafeDom.el("td", { className: numericCols.has(i) ? "num-col" : "" });
            if (cell instanceof Node) td.appendChild(cell);
            else td.textContent = String(cell);
            return td;
          })
        )
      )
    );
    return SafeDom.el("div", { className: "table-scroll" }, [
      SafeDom.el("table", { className: "acn-table" }, [
        SafeDom.el("thead", undefined, [theadRow]),
        tbody,
      ]),
    ]);
  }

  public static showToast(message: string, tone: "info" | "warn" | "success" = "info"): void {
    const host = SafeDom.byId("toast-container");
    const toast = SafeDom.el("div", { className: `acn-toast acn-toast-${tone}`, text: message });
    host.appendChild(toast);
    window.setTimeout(() => {
      toast.classList.add("toast-hide");
      window.setTimeout(() => toast.remove(), 250);
    }, 3200);
  }
}

export class MobileResponsiveCoordinator {
  private lastIsMobileChart = window.innerWidth < 640;
  private lastIsMobileSheet = window.innerWidth < 768;
  private touchStartX = 0;
  private touchStartY = 0;

  private readonly onNavigate: (route: AppRouteId) => void;
  private readonly onClearSingleFilter: (key: keyof FilterCriteria) => void;
  private readonly onViewportBucketChanged: () => void;

  constructor(params: {
    onNavigate: (route: AppRouteId) => void;
    onClearSingleFilter: (key: keyof FilterCriteria) => void;
    onViewportBucketChanged: () => void;
  }) {
    this.onNavigate = params.onNavigate;
    this.onClearSingleFilter = params.onClearSingleFilter;
    this.onViewportBucketChanged = params.onViewportBucketChanged;

    this.applyInitialMobileState();
    this.bindBottomNavigation();
    this.bindSlicerSheetControls();
    this.bindSwipeAndKeyboardGestures();
    this.bindViewportResize();
  }

  public isMobileSheetMode(): boolean {
    return window.innerWidth < 768;
  }

  public syncBodyScrollLock(): void {
    const sidebarOpen = SafeDom.byId("app-sidebar").classList.contains("mobile-open");
    const slicerOpenOnMobile =
      this.isMobileSheetMode() && !SafeDom.byId("global-slicer-panel").classList.contains("hidden");
    const loginOpen = !SafeDom.byId("admin-login-modal").classList.contains("hidden");
    document.body.classList.toggle("scroll-locked", sidebarOpen || slicerOpenOnMobile || loginOpen);
  }

  public toggleSlicerPanel(): void {
    const panel = SafeDom.byId("global-slicer-panel");
    const backdrop = SafeDom.byId("slicer-backdrop");
    const isHidden = panel.classList.contains("hidden");

    if (isHidden) {
      panel.classList.remove("hidden");
      if (this.isMobileSheetMode()) {
        backdrop.classList.remove("hidden");
      }
    } else {
      this.closeSlicerPanel();
    }
    this.syncBodyScrollLock();
  }

  public closeSlicerPanel(): void {
    SafeDom.byId("global-slicer-panel").classList.add("hidden");
    SafeDom.byId("slicer-backdrop").classList.add("hidden");
    this.syncBodyScrollLock();
  }

  public syncRouteActiveState(route: AppRouteId): void {
    document.querySelectorAll<HTMLButtonElement>("[data-mobile-route]").forEach((btn) => {
      const target = btn.getAttribute("data-mobile-route");
      const isAdminGroup =
        target === "admin-logs" && (route === "admin-logs" || route === "admin-security");
      btn.classList.toggle("active", target === route || isAdminGroup);
    });
  }

  public renderActiveFilterChips(criteria: FilterCriteria): void {
    const bar = SafeDom.byId("mobile-active-chips");
    SafeDom.clear(bar);

    const items: [keyof FilterCriteria, string, string][] = [
      ["gradeDashboard", "Nilai", criteria.gradeDashboard],
      ["attendanceGroup", "Kehadiran", criteria.attendanceGroup],
      ["participationLevel", "Partisipasi", criteria.participationLevel],
      ["studyHoursGroup", "Belajar", criteria.studyHoursGroup],
    ];

    const activeItems = items.filter(([, , val]) => val !== "ALL");
    bar.classList.toggle("hidden", activeItems.length === 0);

    for (const [fieldKey, label, val] of activeItems) {
      const chipBtn = SafeDom.el(
        "button",
        {
          className: "filter-chip-btn",
          title: `Hapus filter ${label}`,
          attrs: { type: "button" },
        },
        [
          SafeDom.el("span", { text: `${label}: ${val}` }),
          SafeDom.el("span", { className: "chip-x", text: "×" }),
        ]
      );
      chipBtn.addEventListener("click", () => this.onClearSingleFilter(fieldKey));
      bar.appendChild(chipBtn);
    }

    const mobileCount = SafeDom.byId("mobile-filter-badge");
    mobileCount.textContent = String(activeItems.length);
    mobileCount.classList.toggle("hidden", activeItems.length === 0);
  }

  private applyInitialMobileState(): void {
    // Pada ponsel (< 768px), panel filter dilipat di awal agar kartu KPI langsung terlihat di layar pertama
    if (window.innerWidth < 768) {
      SafeDom.byId("global-slicer-panel").classList.add("hidden");
    }
  }

  private bindBottomNavigation(): void {
    document.querySelectorAll<HTMLButtonElement>("[data-mobile-route]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const route = btn.getAttribute("data-mobile-route") as AppRouteId | null;
        if (route) {
          this.onNavigate(route);
          window.scrollTo({ top: 0, behavior: "smooth" });
        }
      });
    });

    SafeDom.byId("btn-mobile-open-filter").addEventListener("click", () => {
      this.toggleSlicerPanel();
    });
  }

  private bindSlicerSheetControls(): void {
    SafeDom.byId("slicer-backdrop").addEventListener("click", () => {
      this.closeSlicerPanel();
    });

    SafeDom.byId("btn-close-slicer-sheet").addEventListener("click", () => {
      this.closeSlicerPanel();
    });

    SafeDom.byId("btn-close-sidebar-mobile").addEventListener("click", () => {
      SafeDom.byId("app-sidebar").classList.remove("mobile-open");
      SafeDom.byId("sidebar-backdrop").classList.add("hidden");
      this.syncBodyScrollLock();
    });
  }

  private bindSwipeAndKeyboardGestures(): void {
    document.addEventListener(
      "touchstart",
      (e) => {
        const t = e.touches[0];
        if (!t) return;
        this.touchStartX = t.clientX;
        this.touchStartY = t.clientY;
      },
      { passive: true }
    );

    document.addEventListener(
      "touchend",
      (e) => {
        if (window.innerWidth >= 1024) return;
        const t = e.changedTouches[0];
        if (!t) return;
        const dx = t.clientX - this.touchStartX;
        const dy = Math.abs(t.clientY - this.touchStartY);
        if (dy > 60) return;

        const sidebar = SafeDom.byId("app-sidebar");
        const backdrop = SafeDom.byId("sidebar-backdrop");

        if (this.touchStartX < 28 && dx > 65 && !sidebar.classList.contains("mobile-open")) {
          sidebar.classList.add("mobile-open");
          backdrop.classList.remove("hidden");
          this.syncBodyScrollLock();
        } else if (dx < -65 && sidebar.classList.contains("mobile-open")) {
          sidebar.classList.remove("mobile-open");
          backdrop.classList.add("hidden");
          this.syncBodyScrollLock();
        }
      },
      { passive: true }
    );

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        SafeDom.byId("app-sidebar").classList.remove("mobile-open");
        SafeDom.byId("sidebar-backdrop").classList.add("hidden");
        SafeDom.byId("slicer-backdrop").classList.add("hidden");
        if (this.isMobileSheetMode()) {
          SafeDom.byId("global-slicer-panel").classList.add("hidden");
        }
        this.syncBodyScrollLock();
      }
    });
  }

  private bindViewportResize(): void {
    let resizeTimer: number | undefined;
    const onResizeOrRotate = () => {
      window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(() => {
        const nowSheet = window.innerWidth < 768;
        if (nowSheet !== this.lastIsMobileSheet) {
          this.lastIsMobileSheet = nowSheet;
          // Saat beralih ponsel -> desktop tampilkan bar filter; sebaliknya lipat agar rapi
          SafeDom.byId("global-slicer-panel").classList.toggle("hidden", nowSheet);
          SafeDom.byId("slicer-backdrop").classList.add("hidden");
        }
        if (window.innerWidth >= 1024) {
          SafeDom.byId("app-sidebar").classList.remove("mobile-open");
          SafeDom.byId("sidebar-backdrop").classList.add("hidden");
        }
        this.syncBodyScrollLock();

        const nowMobile = window.innerWidth < 640;
        if (nowMobile !== this.lastIsMobileChart) {
          this.lastIsMobileChart = nowMobile;
          this.onViewportBucketChanged();
        }
      }, 160);
    };

    window.addEventListener("resize", onResizeOrRotate);
    window.addEventListener("orientationchange", onResizeOrRotate);
  }
}

export class OlapSegmentDatatableController {
  private allCells: readonly OlapCell[] = [];
  private activeCriteria: FilterCriteria | null = null;
  private searchQuery = "";
  private currentPage = 1;
  private readonly pageSize = 7;
  private readonly onApplySegment: (patch: Partial<FilterCriteria>) => void;

  constructor(onApplySegment: (patch: Partial<FilterCriteria>) => void) {
    this.onApplySegment = onApplySegment;
    const searchInput = SafeDom.byId<HTMLInputElement>("segment-table-search");
    searchInput.addEventListener("input", () => {
      this.searchQuery = searchInput.value.trim().toLowerCase();
      this.currentPage = 1;
      this.render();
    });
  }

  public setData(cells: readonly OlapCell[], criteria: FilterCriteria): void {
    this.allCells = cells;
    this.activeCriteria = criteria;
    this.currentPage = 1;
    this.render();
  }

  public render(): void {
    const tbody = SafeDom.byId("segment-datatable-tbody");
    SafeDom.clear(tbody);
    const crit = this.activeCriteria;

    const filtered = this.allCells
      .filter((c) => {
        if (crit) {
          if (crit.gradeDashboard !== "ALL" && c.gd !== crit.gradeDashboard) return false;
          if (crit.attendanceGroup !== "ALL" && c.att !== crit.attendanceGroup) return false;
          if (crit.participationLevel !== "ALL" && c.part !== crit.participationLevel) return false;
          if (crit.studyHoursGroup !== "ALL" && c.study !== crit.studyHoursGroup) return false;
        }
        if (this.searchQuery) {
          const text = `${c.gd} grade ${c.g} ${c.att} ${c.part} ${c.study}`.toLowerCase();
          if (!text.includes(this.searchQuery)) return false;
        }
        return true;
      })
      .sort((a, b) => b.n - a.n);

    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / this.pageSize));
    if (this.currentPage > totalPages) this.currentPage = totalPages;

    const startIdx = (this.currentPage - 1) * this.pageSize;
    const rows = filtered.slice(startIdx, startIdx + this.pageSize);

    if (rows.length === 0) {
      tbody.appendChild(
        SafeDom.el("tr", undefined, [
          SafeDom.el("td", {
            className: "empty-cell",
            text: "Tidak ada segmen OLAP yang cocok dengan pencarian.",
            attrs: { colspan: "7" },
          }),
        ])
      );
    } else {
      for (const c of rows) {
        const meanScore = c.sumScore / c.n;
        const meanStudy = c.sumStudy / c.n;
        const meanAtt = c.sumAtt / c.n;

        const avatarInitials = `G${c.g}`;
        const filterBtn = SafeDom.el("button", {
          className: "acn-btn acn-btn-outline acn-btn-xs",
          text: "Fokus",
          title: "Terapkan segmen ini ke Slicer Dashboard",
          attrs: { type: "button" },
        });
        filterBtn.addEventListener("click", () => {
          this.onApplySegment({
            gradeDashboard: c.gd,
            attendanceGroup: c.att,
            participationLevel: c.part,
            studyHoursGroup: c.study,
          });
        });

        const tr = SafeDom.el("tr", undefined, [
          SafeDom.el("td", { attrs: { "data-label": "Segmen" } }, [
            SafeDom.el("div", { className: "seg-entity" }, [
              SafeDom.el("span", { className: "acn-avatar-sm", text: avatarInitials }),
              SafeDom.el("div", undefined, [
                SafeDom.el("div", { className: "cell-primary", text: `Grade ${c.g} (${c.gd})` }),
                SafeDom.el("div", { className: "cell-sub", text: `Belajar: ${c.study}` }),
              ]),
            ]),
          ]),
          SafeDom.el("td", { text: c.att, attrs: { "data-label": "Kehadiran" } }),
          SafeDom.el("td", { attrs: { "data-label": "Partisipasi" } }, [
            SafeDom.el("span", { className: "acn-badge acn-badge-soft", text: c.part }),
          ]),
          SafeDom.el("td", {
            className: "num-col font-medium",
            text: c.n.toLocaleString("id-ID"),
            attrs: { "data-label": "Jumlah Siswa" },
          }),
          SafeDom.el("td", {
            className: "num-col font-medium",
            text: meanScore.toFixed(2),
            attrs: { "data-label": "Mean Nilai" },
          }),
          SafeDom.el("td", {
            className: "num-col text-muted",
            text: `${meanStudy.toFixed(1)} j • ${meanAtt.toFixed(1)}%`,
            attrs: { "data-label": "Aktivitas" },
          }),
          SafeDom.el("td", { className: "num-col", attrs: { "data-label": "Aksi" } }, [filterBtn]),
        ]);
        tbody.appendChild(tr);
      }
    }

    const from = total === 0 ? 0 : startIdx + 1;
    const to = Math.min(startIdx + this.pageSize, total);
    SafeDom.byId("segment-table-info").textContent =
      `Menampilkan ${from} – ${to} dari ${total} segmen OLAP`;

    const pager = SafeDom.byId("segment-table-pager");
    SafeDom.clear(pager);

    const prev = SafeDom.el(
      "button",
      {
        className: "acn-btn acn-btn-outline acn-btn-sm",
        attrs: { type: "button", "aria-label": "Halaman sebelumnya" },
      },
      [LucideIconFactory.create("chevronLeft", 15)]
    );
    prev.disabled = this.currentPage <= 1;
    prev.addEventListener("click", () => {
      if (this.currentPage > 1) {
        this.currentPage -= 1;
        this.render();
      }
    });

    const next = SafeDom.el(
      "button",
      {
        className: "acn-btn acn-btn-outline acn-btn-sm",
        attrs: { type: "button", "aria-label": "Halaman berikutnya" },
      },
      [LucideIconFactory.create("chevronRight", 15)]
    );
    next.disabled = this.currentPage >= totalPages;
    next.addEventListener("click", () => {
      if (this.currentPage < totalPages) {
        this.currentPage += 1;
        this.render();
      }
    });

    pager.appendChild(prev);
    pager.appendChild(
      SafeDom.el("span", { className: "pager-indicator", text: `${this.currentPage} / ${totalPages}` })
    );
    pager.appendChild(next);
  }
}

export class ExecutiveBentoView {
  public update(slice: SlicedAnalyticsResult): void {
    SafeDom.byId("stat-val-students").textContent = slice.studentCount.toLocaleString("id-ID");
    SafeDom.byId("stat-change-students").textContent = `${slice.populationSharePct.toFixed(1)}%`;
    SafeDom.byId("stat-desc-students").textContent = slice.isFiltered
      ? "dari populasi N = 1.000.000"
      : "populasi penuh (0 missing)";

    SafeDom.byId("stat-val-score").textContent = slice.meanScore.toFixed(2);
    SafeDom.byId("stat-change-score").textContent = `Med ${slice.medianScore.toFixed(1)}`;
    SafeDom.byId("stat-desc-score").textContent = `• Std Dev ${slice.stdScore.toFixed(2)}`;

    SafeDom.byId("stat-val-corr").textContent =
      slice.pearsonStudyScore >= 0
        ? `+${slice.pearsonStudyScore.toFixed(4)}`
        : slice.pearsonStudyScore.toFixed(4);
    SafeDom.byId("stat-change-corr").textContent = `R² ${slice.rSquaredStudyScorePct.toFixed(1)}%`;
    SafeDom.byId("stat-desc-corr").textContent = "korelasi belajar mandiri";

    SafeDom.byId("insight-study-val").textContent = `${slice.meanStudyHours.toFixed(2)} Jam`;
    SafeDom.byId("insight-att-val").textContent = `${slice.meanAttendance.toFixed(2)}%`;

    this.renderMiniSparkBars(
      "spark-study-bars",
      slice.studyHoursBreakdown.map((b) => b.meanScore),
      true
    );
    this.renderMiniSparkBars(
      "spark-att-bars",
      slice.attendanceBreakdown.map((b) => b.meanScore),
      false
    );

    const gradeA = slice.gradeDashboardBreakdown.find((g) => g.label === "Grade A")?.percentage ?? 0;
    const gradeB = slice.gradeDashboardBreakdown.find((g) => g.label === "Grade B")?.percentage ?? 0;
    const topAB = gradeA + gradeB;
    SafeDom.byId("bento-top-ab-pct").textContent = `${topAB.toFixed(2)}%`;
    SafeDom.byId("bento-grade-a-share").textContent = `${gradeA.toFixed(1)}%`;

    const gradeListHost = SafeDom.byId("bento-grade-progress-list");
    SafeDom.clear(gradeListHost);
    const shortBadges: Record<string, string> = {
      "Grade A": "A",
      "Grade B": "B",
      "Grade C": "C",
      "Grade D/F": "DF",
    };

    for (const item of slice.gradeDashboardBreakdown) {
      const fillBar = SafeDom.el("div", { className: "acn-progress-fill" });
      fillBar.style.width = `${Math.max(0, Math.min(100, item.percentage)).toFixed(1)}%`;

      const row = SafeDom.el("div", { className: "grade-prog-row" }, [
        SafeDom.el("div", { className: "grade-prog-left" }, [
          SafeDom.el("div", { className: "acn-icon-box", text: shortBadges[item.label] ?? "G" }),
          SafeDom.el("div", undefined, [
            SafeDom.el("div", { className: "cell-primary", text: item.label }),
            SafeDom.el("div", {
              className: "cell-sub",
              text: `${item.count.toLocaleString("id-ID")} • Mean ${item.meanScore.toFixed(1)}`,
            }),
          ]),
        ]),
        SafeDom.el("div", { className: "grade-prog-right" }, [
          SafeDom.el("div", { className: "grade-prog-pct", text: `${item.percentage.toFixed(1)}%` }),
          SafeDom.el("div", { className: "acn-progress-track" }, [fillBar]),
        ]),
      ]);
      gradeListHost.appendChild(row);
    }

    SafeDom.byId("submetric-median").textContent = `${slice.medianScore.toFixed(2)} / 100`;
    SafeDom.byId("submetric-part").textContent = `${slice.meanParticipation.toFixed(2)} / 10`;
    SafeDom.byId("submetric-range").textContent =
      slice.studentCount > 0 ? `${slice.minScore.toFixed(1)} – ${slice.maxScore.toFixed(1)}` : "-";
    SafeDom.byId("submetric-iqr").textContent =
      `${slice.iqrExtremeCount.toLocaleString("id-ID")} (${slice.iqrExtremePct.toFixed(2)}%)`;

    const r2Rounded = Math.round(slice.rSquaredStudyScorePct);
    SafeDom.byId("bento-r2-big").textContent = `${r2Rounded}%`;

    const rFormatted =
      slice.pearsonStudyScore >= 0
        ? `+${slice.pearsonStudyScore.toFixed(4)}`
        : slice.pearsonStudyScore.toFixed(4);
    const scatterBadge = document.getElementById("chart-scatter-r-badge");
    if (scatterBadge) {
      scatterBadge.textContent = `r = ${rFormatted}`;
    }

    const r2Desc = document.getElementById("bento-r2-desc");
    if (r2Desc) {
      if (!slice.isFiltered) {
        r2Desc.textContent =
          "Waktu belajar mandiri mingguan berkorelasi positif sangat kuat terhadap nilai akhir (r = +0.8122; ρ = +0.8450), sedangkan kehadiran dan partisipasi kelas bersifat merata lintas kelompok.";
      } else if (slice.studentCount < 3) {
        r2Desc.textContent =
          "Jumlah siswa pada filter aktif terlalu sedikit untuk menghitung korelasi secara statistik.";
      } else {
        r2Desc.textContent =
          `Pada segmen filter aktif (${slice.studentCount.toLocaleString("id-ID")} siswa), jam belajar mandiri memiliki korelasi r = ${rFormatted} dengan daya jelas R² sebesar ${slice.rSquaredStudyScorePct.toFixed(1)}% terhadap variasi nilai akhir.`;
      }
    }

    const pillHost = SafeDom.byId("bento-r2-pills");
    SafeDom.clear(pillHost);
    const totalPills = 24;
    const filledPills = Math.round(
      (Math.min(100, Math.max(0, slice.rSquaredStudyScorePct)) * totalPills) / 100
    );
    for (let i = 0; i < totalPills; i += 1) {
      pillHost.appendChild(
        SafeDom.el("span", {
          className: `cohort-pill ${i < filledPills ? "cohort-pill-filled" : ""}`,
        })
      );
    }
  }

  private renderMiniSparkBars(hostId: string, values: readonly number[], strongFill: boolean): void {
    const host = SafeDom.byId(hostId);
    SafeDom.clear(host);
    const maxVal = Math.max(100, ...values);
    for (const val of values) {
      const hPct = Math.max(14, Math.round((val / maxVal) * 100));
      const bar = SafeDom.el("span", {
        className: `spark-bar ${strongFill ? "spark-bar-primary" : "spark-bar-soft"}`,
      });
      bar.style.height = `${hPct}%`;
      host.appendChild(bar);
    }
  }
}

export class DeepStatisticsView {
  private readonly datamart: DatamartPayload;
  private readonly onSelectPivotSegment: (gradeDashboard: string, attendanceGroup: string) => void;

  constructor(
    datamart: DatamartPayload,
    onSelectPivotSegment: (gradeDashboard: string, attendanceGroup: string) => void
  ) {
    this.datamart = datamart;
    this.onSelectPivotSegment = onSelectPivotSegment;
  }

  public renderAll(activeCriteria: FilterCriteria): void {
    this.renderInteractiveSlicerMatrix(activeCriteria);
    this.renderBoxplotDiagrams();
    this.renderDataQualityTables();
    this.renderDescriptiveAndGradeTables();
    this.renderCorrelationSection();
  }

  public renderInteractiveSlicerMatrix(activeCriteria: FilterCriteria): void {
    const host = SafeDom.byId("slicer-pivot-container");
    SafeDom.clear(host);

    const attCols = this.datamart.dimensions.attendanceGroups;
    const thead = SafeDom.el("thead", undefined, [
      SafeDom.el("tr", undefined, [
        SafeDom.el("th", { text: "Kategori Nilai \\ Kehadiran" }),
        ...attCols.map((c) => SafeDom.el("th", { text: c, className: "num-col" })),
      ]),
    ]);

    const tbodyRows = this.datamart.reports.slicerPivotMatrix.map((row) => {
      const cells = attCols.map((att) => {
        const seg = row.segments[att] ?? { count: 0, meanScore: 0 };
        const isSelected =
          activeCriteria.gradeDashboard === row.gradeDashboard &&
          activeCriteria.attendanceGroup === att;

        const btn = SafeDom.el(
          "button",
          {
            className: `pivot-cell-btn ${isSelected ? "pivot-selected" : ""}`,
            title: `Klik untuk memfilter ${row.gradeDashboard} & Kehadiran ${att}`,
            attrs: { type: "button" },
          },
          [
            SafeDom.el("strong", { text: `${seg.count.toLocaleString("id-ID")} siswa` }),
            SafeDom.el("span", { text: `Rata-rata: ${seg.meanScore.toFixed(2)}` }),
          ]
        );
        btn.addEventListener("click", () => this.onSelectPivotSegment(row.gradeDashboard, att));
        return SafeDom.el("td", { className: "num-col" }, [btn]);
      });

      return SafeDom.el("tr", undefined, [
        SafeDom.el("td", { className: "cell-primary", text: row.gradeDashboard }),
        ...cells,
      ]);
    });

    host.appendChild(
      SafeDom.el("div", { className: "table-scroll" }, [
        SafeDom.el("table", { className: "acn-table" }, [
          thead,
          SafeDom.el("tbody", undefined, tbodyRows),
        ]),
      ])
    );
  }

  private renderBoxplotDiagrams(): void {
    const host = SafeDom.byId("boxplot-visual-container");
    SafeDom.clear(host);

    this.datamart.reports.dataQuality.outliers.forEach((item: OutlierRecord) => {
      const span = Math.max(1e-6, item.actualMax - item.actualMin);
      const pct = (val: number) => Math.max(0, Math.min(100, ((val - item.actualMin) / span) * 100));

      const wLowPct = pct(item.whiskerLow);
      const q1Pct = pct(item.q1);
      const medPct = pct(item.median);
      const q3Pct = pct(item.q3);
      const wHighPct = pct(item.whiskerHigh);

      const whiskerLine = SafeDom.el("div", { className: "bx-whisker-line" });
      whiskerLine.style.left = `${wLowPct}%`;
      whiskerLine.style.width = `${Math.max(1, wHighPct - wLowPct)}%`;

      const iqrBox = SafeDom.el("div", { className: "bx-iqr-box" });
      iqrBox.style.left = `${q1Pct}%`;
      iqrBox.style.width = `${Math.max(1.5, q3Pct - q1Pct)}%`;

      const medLine = SafeDom.el("div", { className: "bx-median-line" });
      medLine.style.left = `${medPct}%`;

      host.appendChild(
        SafeDom.el("div", { className: "acn-subcard" }, [
          SafeDom.el("div", { className: "bx-head" }, [
            SafeDom.el("strong", { text: item.label }),
            SafeDom.el("span", {
              className: "acn-badge acn-badge-warn",
              text: `IQR: ${item.iqrOutlierCount.toLocaleString("id-ID")} (${item.iqrOutlierPct.toFixed(2)}%)`,
            }),
          ]),
          SafeDom.el("div", { className: "bx-track" }, [whiskerLine, iqrBox, medLine]),
          SafeDom.el("div", { className: "bx-stats" }, [
            SafeDom.el("span", { text: `Min: ${item.actualMin}` }),
            SafeDom.el("span", { text: `Q1: ${item.q1}` }),
            SafeDom.el("strong", { text: `Med: ${item.median}` }),
            SafeDom.el("span", { text: `Q3: ${item.q3}` }),
            SafeDom.el("span", { text: `Max: ${item.actualMax}` }),
          ]),
        ])
      );
    });
  }

  private renderDataQualityTables(): void {
    const outHost = SafeDom.byId("rm1-outlier-table-container");
    SafeDom.clear(outHost);
    const outRows = this.datamart.reports.dataQuality.outliers.map((o) => [
      o.label,
      `[${o.domainMin.toFixed(1)}, ${o.domainMax.toFixed(1)}]`,
      `[${o.actualMin.toFixed(1)}, ${o.actualMax.toFixed(1)}]`,
      o.outOfDomainCount,
      o.iqr.toFixed(2),
      `[${o.lowerFence.toFixed(2)}, ${o.upperFence.toFixed(2)}]`,
      `${o.iqrOutlierCount.toLocaleString("id-ID")} (${o.iqrOutlierPct.toFixed(2)}%)`,
    ]);
    outHost.appendChild(
      SafeDom.buildTable(
        ["Variabel Numerik", "Domain Sah", "Rentang Aktual", "Out-of-Range", "IQR", "Batas IQR", "Titik Ekstrem"],
        outRows,
        new Set([1, 2, 3, 4, 5, 6])
      )
    );

    const compHost = SafeDom.byId("rm1-completeness-container");
    SafeDom.clear(compHost);
    const compRows = this.datamart.reports.dataQuality.completeness.map((c) => [
      c.column,
      c.dtype,
      c.nonNullCount.toLocaleString("id-ID"),
      c.missingCount,
      c.emptyStringCount,
      c.uniqueCount.toLocaleString("id-ID"),
    ]);
    compHost.appendChild(
      SafeDom.buildTable(
        ["Atribut", "Tipe Mentah", "Non-Null", "Missing", "String Kosong", "Nilai Unik"],
        compRows,
        new Set([2, 3, 4, 5])
      )
    );
  }

  private renderDescriptiveAndGradeTables(): void {
    const descHost = SafeDom.byId("rm2-desc-table-container");
    SafeDom.clear(descHost);
    const descRows = this.datamart.reports.descriptiveStats.map((d) => [
      d.variable,
      d.mean.toFixed(2),
      d.std.toFixed(2),
      d.min.toFixed(2),
      d.q1.toFixed(2),
      d.median.toFixed(2),
      d.q3.toFixed(2),
      d.max.toFixed(2),
      d.skewness.toFixed(3),
      d.kurtosis.toFixed(3),
    ]);
    descHost.appendChild(
      SafeDom.buildTable(
        ["Variabel", "Mean", "Std Dev", "Min", "Q1", "Median", "Q3", "Max", "Skewness", "Kurtosis"],
        descRows,
        new Set([1, 2, 3, 4, 5, 6, 7, 8, 9])
      )
    );

    const gradeHost = SafeDom.byId("rm2-grade-table-container");
    SafeDom.clear(gradeHost);
    const gradeRows = this.datamart.reports.gradeDistribution.map((g) => [
      `Grade ${g.grade}`,
      g.count.toLocaleString("id-ID"),
      `${g.percentage.toFixed(2)}%`,
      `${g.cumulativePercentage.toFixed(2)}%`,
      g.meanScore.toFixed(2),
      g.medianScore.toFixed(2),
      `${g.meanStudyHours.toFixed(2)} jam`,
      `${g.meanAttendance.toFixed(2)}%`,
      g.meanParticipation.toFixed(2),
    ]);
    gradeHost.appendChild(
      SafeDom.buildTable(
        ["Kategori", "Jumlah Siswa", "Proporsi", "Kumulatif", "Mean Skor", "Median Skor", "Mean Belajar", "Mean Kehadiran", "Mean Partisipasi"],
        gradeRows,
        new Set([1, 2, 3, 4, 5, 6, 7, 8])
      )
    );
  }

  private renderCorrelationSection(): void {
    const bivHost = SafeDom.byId("rm3-bivariate-table-container");
    SafeDom.clear(bivHost);
    const bivRows = this.datamart.reports.correlations.bivariate.map((b) => [
      b.variable,
      b.pearsonR.toFixed(4),
      `${b.rSquaredPct.toFixed(2)}%`,
      b.pearsonP,
      b.spearmanRho.toFixed(4),
      b.spearmanP,
      SafeDom.el("span", {
        className: `acn-badge ${b.significant ? "acn-badge-ok" : "acn-badge-soft"}`,
        text: b.significant ? "Signifikan (α=0.05)" : "Tidak Signifikan",
      }),
      b.interpretation,
    ]);
    bivHost.appendChild(
      SafeDom.buildTable(
        ["Variabel Aktivitas", "Pearson (r)", "Determinasi (R²)", "p-value (r)", "Spearman (ρ)", "p-value (ρ)", "Status Uji", "Interpretasi"],
        bivRows,
        new Set([1, 2, 3, 4, 5])
      )
    );

    const heatHost = SafeDom.byId("rm3-corr-heatmap-container");
    SafeDom.clear(heatHost);
    const labels = this.datamart.reports.correlations.matrixLabels;
    heatHost.appendChild(
      this.buildMatrixCard("Matriks Korelasi Linier Pearson (r)", labels, this.datamart.reports.correlations.pearsonMatrix)
    );
    heatHost.appendChild(
      this.buildMatrixCard("Matriks Korelasi Peringkat Spearman (ρ)", labels, this.datamart.reports.correlations.spearmanMatrix)
    );
  }

  private buildMatrixCard(
    title: string,
    labels: readonly string[],
    matrix: readonly (readonly number[])[]
  ): HTMLElement {
    const headerRow = SafeDom.el("tr", undefined, [
      SafeDom.el("th", { text: "" }),
      ...labels.map((l) => SafeDom.el("th", { text: l, className: "num-col" })),
    ]);
    const bodyRows = matrix.map((row, rIdx) => {
      const tds = row.map((val) => {
        const intensity = Math.min(1, Math.abs(val));
        const td = SafeDom.el("td", { className: "num-col font-medium", text: val.toFixed(4) });
        td.style.backgroundColor =
          val >= 0
            ? `rgba(13, 148, 136, ${(0.08 + intensity * 0.62).toFixed(2)})`
            : `rgba(234, 88, 12, ${(0.08 + intensity * 0.62).toFixed(2)})`;
        if (intensity > 0.55) td.style.color = "#FFFFFF";
        return td;
      });
      return SafeDom.el("tr", undefined, [
        SafeDom.el("td", { className: "cell-primary", text: labels[rIdx] }),
        ...tds,
      ]);
    });

    return SafeDom.el("div", { className: "acn-subcard" }, [
      SafeDom.el("h4", { className: "subcard-heading", text: title }),
      SafeDom.el("div", { className: "table-scroll" }, [
        SafeDom.el("table", { className: "acn-table" }, [
          SafeDom.el("thead", undefined, [headerRow]),
          SafeDom.el("tbody", undefined, bodyRows),
        ]),
      ]),
    ]);
  }
}

export class DashboardController {
  private readonly auditLog = new SecurityAuditLog();
  private readonly sanitizer = new InputSanitizer(this.auditLog);
  private readonly rateLimiter = new ClientRateLimiter(this.auditLog);
  private readonly verifier = new WebCryptoIntegrityVerifier(this.auditLog);
  private readonly repository = new DatamartRepository(this.verifier, this.auditLog);
  private readonly sessionManager = new AdminSessionManager(this.auditLog);
  private readonly adminLogsClient = new AdminLogsApiClient(this.sessionManager, this.auditLog);
  private readonly csvExporter = new SafeCsvExportService(
    this.sanitizer,
    this.rateLimiter,
    this.auditLog
  );

  private datamart: DatamartPayload | null = null;
  private manifest: IntegrityManifest | null = null;
  private integrity: IntegrityVerificationStatus | null = null;
  private filterStore: FilterStateStore | null = null;
  private olapEngine: OlapCubeEngine | null = null;
  private chartOrchestrator: DashboardChartOrchestrator | null = null;
  private mobileCoordinator: MobileResponsiveCoordinator | null = null;
  private bentoView = new ExecutiveBentoView();
  private segmentTable: OlapSegmentDatatableController | null = null;
  private deepStatsView: DeepStatisticsView | null = null;
  private loginModal: AdminLoginModalController | null = null;
  private adminLogsView: AdminLogsWorkspaceView | null = null;
  private adminSecurityView: AdminSecurityIsolationView | null = null;

  private activeRoute: AppRouteId = "overview";
  private pendingAdminRoute: AppRouteId | null = null;
  private currentSlice: SlicedAnalyticsResult | null = null;
  private isDarkTheme = false;
  private isSidebarCollapsed = false;

  public async bootstrap(): Promise<void> {
    this.mountStaticIcons();
    this.initTheme();
    this.bindShellControls();

    this.mobileCoordinator = new MobileResponsiveCoordinator({
      onNavigate: (route) => this.navigateTo(route),
      onClearSingleFilter: (fieldKey) => {
        this.filterStore?.updatePartial({ [fieldKey]: "ALL" });
      },
      onViewportBucketChanged: () => {
        if (!this.currentSlice || !this.chartOrchestrator) return;
        if (this.activeRoute === "overview") {
          this.chartOrchestrator.renderBentoCharts(this.currentSlice, this.isDarkTheme);
        } else if (this.activeRoute === "charts") {
          this.chartOrchestrator.renderStudioCharts(this.currentSlice, this.isDarkTheme);
        }
      },
    });

    this.loginModal = new AdminLoginModalController(
      this.sessionManager,
      () => {
        const target = this.pendingAdminRoute ?? "admin-logs";
        this.pendingAdminRoute = null;
        this.mobileCoordinator?.syncBodyScrollLock();
        SafeDom.showToast("Login Admin berhasil.", "success");
        this.navigateTo(target);
      },
      () => {
        this.pendingAdminRoute = null;
        this.mobileCoordinator?.syncBodyScrollLock();
      }
    );

    this.adminLogsView = new AdminLogsWorkspaceView({
      logsClient: this.adminLogsClient,
      clientAuditLog: this.auditLog,
      sanitizer: this.sanitizer,
      rateLimiter: this.rateLimiter,
      onNotify: (msg, tone) => SafeDom.showToast(msg, tone),
    });

    this.adminSecurityView = new AdminSecurityIsolationView({
      logsClient: this.adminLogsClient,
      onReverifyBrowserSha: async () => {
        const nextInt = await this.repository.reverifyInMemory();
        this.integrity = nextInt;
        return nextInt;
      },
      onLogsUpdated: () => {
        if (this.sessionManager.isAdmin()) {
          void this.adminLogsView?.loadAndRender();
        }
      },
      onNotify: (msg, tone) => SafeDom.showToast(msg, tone),
    });

    this.sessionManager.subscribe((session) => {
      this.renderAuthRoleUi(session);
      if (
        !session.authenticated &&
        (this.activeRoute === "admin-logs" || this.activeRoute === "admin-security")
      ) {
        this.navigateTo("overview");
      }
    });

    try {
      const [{ payload, manifest, integrity }] = await Promise.all([
        this.repository.loadVerifiedDatamart(),
        this.sessionManager.restoreSession(),
      ]);

      this.datamart = payload;
      this.manifest = manifest;
      this.integrity = integrity;
      this.olapEngine = new OlapCubeEngine(payload);
      this.filterStore = new FilterStateStore(payload.dimensions, this.sanitizer);
      this.chartOrchestrator = new DashboardChartOrchestrator(payload.dimensions);

      this.segmentTable = new OlapSegmentDatatableController((patch) => {
        this.filterStore?.updatePartial(patch);
        SafeDom.showToast("Filter diperbarui dari baris segmen OLAP.", "info");
      });

      this.deepStatsView = new DeepStatisticsView(payload, (gd, att) => {
        this.filterStore?.updatePartial({ gradeDashboard: gd, attendanceGroup: att });
        this.navigateTo("overview");
        SafeDom.showToast(`Slicer disetel ke ${gd} • Kehadiran ${att}`, "info");
      });

      this.populateFilterSelects(payload);
      this.renderAuthRoleUi(this.sessionManager.getSession());

      this.filterStore.subscribe((criteria) => {
        this.syncFilterUi(criteria);
        this.recomputeAndRender(criteria);
      });

      const initialCriteria = this.filterStore.getCriteria();
      this.syncFilterUi(initialCriteria);
      this.recomputeAndRender(initialCriteria);
      this.deepStatsView.renderAll(initialCriteria);
      this.adminSecurityView.render(payload, manifest, integrity);

      SafeDom.byId("app-loading").classList.add("hidden");
      SafeDom.byId("app-layout").classList.remove("hidden");
    } catch {
      SafeDom.byId("loading-message").textContent = "Gagal memuat data. Muat ulang halaman.";
      SafeDom.byId("loading-spinner").classList.add("hidden");
    }
  }

  private recomputeAndRender(criteria: FilterCriteria): void {
    if (!this.olapEngine || !this.datamart || !this.chartOrchestrator) return;
    const slice = this.olapEngine.slice(criteria);
    this.currentSlice = slice;

    this.bentoView.update(slice);
    this.segmentTable?.setData(this.datamart.olapCube, criteria);
    this.deepStatsView?.renderInteractiveSlicerMatrix(criteria);

    if (this.activeRoute === "overview") {
      this.chartOrchestrator.renderBentoCharts(slice, this.isDarkTheme);
    } else if (this.activeRoute === "charts") {
      this.chartOrchestrator.renderStudioCharts(slice, this.isDarkTheme);
    }
  }

  private navigateTo(route: AppRouteId): void {
    const isAdminOnly = route === "admin-logs" || route === "admin-security";
    if (isAdminOnly && !this.sessionManager.isAdmin()) {
      this.pendingAdminRoute = route;
      this.loginModal?.open();
      return;
    }

    this.activeRoute = route;

    SafeDom.byId("app-sidebar").classList.remove("mobile-open");
    SafeDom.byId("sidebar-backdrop").classList.add("hidden");
    this.mobileCoordinator?.syncBodyScrollLock();
    this.mobileCoordinator?.syncRouteActiveState(route);

    const routeTitles: Record<AppRouteId, [string, string]> = {
      overview: ["Dashboard", "Ikhtisar Performa"],
      charts: ["Dashboard", "Eksplorasi Grafik"],
      statistics: ["Laporan", "Kualitas & Statistik"],
      "admin-logs": ["Admin", "Log Audit & Aktivitas"],
      "admin-security": ["Admin", "Keamanan & Isolasi API"],
    };

    const [groupLabel, pageLabel] = routeTitles[route];
    SafeDom.byId("breadcrumb-group").textContent = groupLabel;
    SafeDom.byId("breadcrumb-page").textContent = pageLabel;

    document.querySelectorAll<HTMLElement>(".route-view").forEach((view) => {
      view.classList.toggle("hidden", view.id !== `view-${route}`);
    });
    document.querySelectorAll<HTMLButtonElement>("[data-route]").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-route") === route);
    });

    if (this.currentSlice && this.chartOrchestrator) {
      const targetSlice = this.currentSlice;
      const orchestrator = this.chartOrchestrator;
      window.requestAnimationFrame(() => {
        if (this.activeRoute !== route) return;
        if (route === "overview") {
          orchestrator.renderBentoCharts(targetSlice, this.isDarkTheme);
        } else if (route === "charts") {
          orchestrator.renderStudioCharts(targetSlice, this.isDarkTheme);
        }
      });
    }

    if (route === "admin-logs") {
      void this.adminLogsView?.loadAndRender();
    } else if (route === "admin-security" && this.datamart && this.manifest && this.integrity) {
      this.adminSecurityView?.render(this.datamart, this.manifest, this.integrity);
    }
  }

  private renderAuthRoleUi(session: AuthSessionState): void {
    const isAdmin = session.authenticated && session.role === "admin";

    SafeDom.byId("profile-initials").textContent = isAdmin ? "AD" : "VP";
    SafeDom.byId("profile-dropdown-initials").textContent = isAdmin ? "AD" : "VP";
    SafeDom.byId("profile-name").textContent = session.user.displayName;
    SafeDom.byId("profile-role-sub").textContent = isAdmin
      ? session.user.roleLabel
      : "Viewer (Publik)";
    SafeDom.byId("header-role-chip").textContent = isAdmin ? "Admin" : "Viewer";
    SafeDom.byId("header-role-chip").className = `acn-badge hide-xs ${isAdmin ? "acn-badge-ok" : "acn-badge-outline"}`;

    SafeDom.byId("sidebar-role-title").textContent = session.user.displayName;
    SafeDom.byId("sidebar-role-sub").textContent = isAdmin
      ? "Sesi Admin Aktif"
      : "Mode Publik (Viewer)";

    SafeDom.byId("label-sidebar-role").textContent = isAdmin ? "Keluar Admin" : "Login Admin";
    const sidebarRoleIcon = document.getElementById("icon-sidebar-role");
    if (sidebarRoleIcon) {
      SafeDom.clear(sidebarRoleIcon);
      sidebarRoleIcon.appendChild(LucideIconFactory.create(isAdmin ? "logOut" : "logIn", 15));
    }

    SafeDom.byId("sidebar-admin-group").classList.toggle("hidden", !isAdmin);
    SafeDom.byId("menu-item-login-admin").classList.toggle("hidden", isAdmin);
    SafeDom.byId("menu-item-open-logs").classList.toggle("hidden", !isAdmin);
    SafeDom.byId("menu-item-logout-admin").classList.toggle("hidden", !isAdmin);

    const mobAdminBtn = document.getElementById("mob-nav-admin-btn");
    const mobNav = document.getElementById("mobile-bottom-nav");
    if (mobAdminBtn && mobNav) {
      mobAdminBtn.classList.toggle("hidden", !isAdmin);
      mobNav.classList.toggle("mobile-nav-4col", !isAdmin);
    }

    document.querySelectorAll<HTMLElement>(".admin-lock-badge").forEach((b) => {
      b.textContent = isAdmin ? "Aktif" : "Terkunci";
      b.className = `nav-badge admin-lock-badge ${isAdmin ? "nav-badge-ok" : ""}`;
    });

    const mobileAdminIcon = document.getElementById("icon-mob-admin");
    if (mobileAdminIcon) {
      SafeDom.clear(mobileAdminIcon);
      mobileAdminIcon.appendChild(LucideIconFactory.create(isAdmin ? "shieldCheck" : "lock", 19));
    }
  }

  private mountStaticIcons(): void {
    const iconTargets: [string, IconName, number][] = [
      ["icon-sidebar-trigger", "panelLeft", 18],
      ["icon-close-sidebar-mob", "x", 18],
      ["icon-close-slicer-mob", "x", 18],
      ["icon-close-login", "x", 18],
      ["icon-submit-login", "logIn", 16],
      ["icon-sidebar-role", "logIn", 15],
      ["icon-menu-login", "logIn", 15],
      ["icon-menu-logs", "scrollText", 15],
      ["icon-menu-logout", "logOut", 15],
      ["icon-mob-logout-1", "logOut", 15],
      ["icon-mob-logout-2", "logOut", 15],
      ["icon-nav-overview", "layoutDashboard", 18],
      ["icon-nav-charts", "chartColumn", 18],
      ["icon-nav-stats", "database", 18],
      ["icon-nav-logs", "scrollText", 18],
      ["icon-nav-security", "shieldCheck", 18],
      ["icon-filter-btn", "filter", 16],
      ["icon-export-btn", "download", 16],
      ["icon-stat-students", "users", 17],
      ["icon-stat-score", "graduationCap", 17],
      ["icon-stat-corr", "trendingUp", 17],
      ["icon-bento-up", "chevronUp", 16],
      ["icon-sub-median", "sparkles", 18],
      ["icon-sub-part", "users", 18],
      ["icon-sub-range", "chartColumn", 18],
      ["icon-sub-iqr", "alertTriangle", 18],
      ["icon-seg-search", "search", 15],
      ["icon-adm-refresh", "refresh", 15],
      ["icon-adm-export", "download", 15],
      ["icon-mob-overview", "layoutDashboard", 19],
      ["icon-mob-charts", "chartColumn", 19],
      ["icon-mob-stats", "database", 19],
      ["icon-mob-filter", "filter", 19],
      ["icon-mob-admin", "lock", 19],
    ];

    for (const [id, iconName, size] of iconTargets) {
      const holder = document.getElementById(id);
      if (holder) {
        SafeDom.clear(holder);
        holder.appendChild(LucideIconFactory.create(iconName, size));
      }
    }
  }

  private bindShellControls(): void {
    document.querySelectorAll<HTMLButtonElement>("[data-route]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const r = btn.getAttribute("data-route") as AppRouteId | null;
        if (r) this.navigateTo(r);
      });
    });

    SafeDom.byId("btn-sidebar-trigger").addEventListener("click", () => {
      if (window.innerWidth < 1024) {
        const sb = SafeDom.byId("app-sidebar");
        const open = !sb.classList.contains("mobile-open");
        sb.classList.toggle("mobile-open", open);
        SafeDom.byId("sidebar-backdrop").classList.toggle("hidden", !open);
        this.mobileCoordinator?.syncBodyScrollLock();
      } else {
        this.isSidebarCollapsed = !this.isSidebarCollapsed;
        SafeDom.byId("app-layout").classList.toggle("sidebar-collapsed", this.isSidebarCollapsed);
      }
    });

    SafeDom.byId("sidebar-backdrop").addEventListener("click", () => {
      SafeDom.byId("app-sidebar").classList.remove("mobile-open");
      SafeDom.byId("sidebar-backdrop").classList.add("hidden");
      this.mobileCoordinator?.syncBodyScrollLock();
    });

    SafeDom.byId("btn-toggle-slicer").addEventListener("click", () => {
      this.mobileCoordinator?.toggleSlicerPanel();
    });

    const setupDropdown = (triggerId: string, menuId: string) => {
      const trigger = SafeDom.byId(triggerId);
      const menu = SafeDom.byId(menuId);
      trigger.addEventListener("click", (e) => {
        e.stopPropagation();
        const willOpen = menu.classList.contains("hidden");
        document.querySelectorAll(".acn-dropdown-menu").forEach((m) => m.classList.add("hidden"));
        menu.classList.toggle("hidden", !willOpen);
      });
    };

    setupDropdown("btn-export-dropdown", "export-dropdown-menu");
    setupDropdown("btn-profile-dropdown", "profile-dropdown-menu");

    document.addEventListener("click", () => {
      document.querySelectorAll(".acn-dropdown-menu").forEach((m) => m.classList.add("hidden"));
    });

    SafeDom.byId("btn-export-slice").addEventListener("click", () => {
      if (!this.currentSlice) return;
      const ok = this.csvExporter.exportSlicedSummary(this.currentSlice);
      SafeDom.showToast(
        ok ? "Ringkasan CSV filter aktif berhasil diunduh." : "Batas laju unduhan tercapai.",
        ok ? "success" : "warn"
      );
    });

    SafeDom.byId("btn-export-cube").addEventListener("click", () => {
      if (!this.datamart) return;
      const ok = this.csvExporter.exportBiCube(this.datamart);
      SafeDom.showToast(
        ok ? "Berkas BI Cube (335 segmen) berhasil diunduh." : "Batas laju unduhan tercapai.",
        ok ? "success" : "warn"
      );
    });

    SafeDom.byId("btn-sidebar-role-action").addEventListener("click", () => {
      if (this.sessionManager.isAdmin()) {
        void this.sessionManager.logout().then(() => {
          SafeDom.showToast("Telah keluar dari sesi Administrator.", "info");
        });
      } else {
        this.loginModal?.open();
      }
    });

    SafeDom.byId("menu-item-login-admin").addEventListener("click", () => this.loginModal?.open());
    SafeDom.byId("menu-item-open-logs").addEventListener("click", () => this.navigateTo("admin-logs"));
    const handleLogout = () => {
      void this.sessionManager.logout().then(() => {
        SafeDom.showToast("Telah keluar dari sesi Administrator.", "info");
      });
    };
    SafeDom.byId("menu-item-logout-admin").addEventListener("click", handleLogout);
    SafeDom.byId("btn-mobile-logout-1").addEventListener("click", handleLogout);
    SafeDom.byId("btn-mobile-logout-2").addEventListener("click", handleLogout);

    SafeDom.byId("btn-reset-filters").addEventListener("click", () => {
      this.filterStore?.resetAll();
      SafeDom.showToast("Seluruh filter dikembalikan ke populasi penuh.", "info");
    });

    SafeDom.byId("btn-apply-mobile-slicer").addEventListener("click", () => {
      this.mobileCoordinator?.closeSlicerPanel();
    });
  }

  private populateFilterSelects(payload: DatamartPayload): void {
    const fill = (id: string, allLabel: string, items: readonly string[]) => {
      const sel = SafeDom.byId<HTMLSelectElement>(id);
      SafeDom.clear(sel);
      sel.appendChild(SafeDom.el("option", { text: allLabel, attrs: { value: "ALL" } }));
      for (const opt of items) {
        sel.appendChild(SafeDom.el("option", { text: opt, attrs: { value: opt } }));
      }
    };

    fill("filter-grade", "Semua Kategori Nilai", payload.dimensions.dashboardGrades);
    fill("filter-attendance", "Semua Tingkat Kehadiran", payload.dimensions.attendanceGroups);
    fill("filter-participation", "Semua Partisipasi Kelas", payload.dimensions.participationLevels);
    fill("filter-study", "Semua Jam Belajar Mandiri", payload.dimensions.studyHoursGroups);

    SafeDom.byId<HTMLSelectElement>("filter-grade").addEventListener("change", (e) =>
      this.filterStore?.updatePartial({ gradeDashboard: (e.target as HTMLSelectElement).value })
    );
    SafeDom.byId<HTMLSelectElement>("filter-attendance").addEventListener("change", (e) =>
      this.filterStore?.updatePartial({ attendanceGroup: (e.target as HTMLSelectElement).value })
    );
    SafeDom.byId<HTMLSelectElement>("filter-participation").addEventListener("change", (e) =>
      this.filterStore?.updatePartial({ participationLevel: (e.target as HTMLSelectElement).value })
    );
    SafeDom.byId<HTMLSelectElement>("filter-study").addEventListener("change", (e) =>
      this.filterStore?.updatePartial({ studyHoursGroup: (e.target as HTMLSelectElement).value })
    );
  }

  private syncFilterUi(criteria: FilterCriteria): void {
    SafeDom.byId<HTMLSelectElement>("filter-grade").value = criteria.gradeDashboard;
    SafeDom.byId<HTMLSelectElement>("filter-attendance").value = criteria.attendanceGroup;
    SafeDom.byId<HTMLSelectElement>("filter-participation").value = criteria.participationLevel;
    SafeDom.byId<HTMLSelectElement>("filter-study").value = criteria.studyHoursGroup;

    const activeCount = [
      criteria.gradeDashboard,
      criteria.attendanceGroup,
      criteria.participationLevel,
      criteria.studyHoursGroup,
    ].filter((v) => v !== "ALL").length;

    const countBadge = SafeDom.byId("slicer-active-count");
    countBadge.textContent = String(activeCount);
    countBadge.classList.toggle("hidden", activeCount === 0);

    this.mobileCoordinator?.renderActiveFilterChips(criteria);
  }

  private initTheme(): void {
    try {
      this.isDarkTheme = window.localStorage.getItem("k8_acn_theme") === "dark";
    } catch {
      this.isDarkTheme = false;
    }
    this.applyThemeDom();

    SafeDom.byId("btn-theme-toggle").addEventListener("click", () => {
      this.isDarkTheme = !this.isDarkTheme;
      try {
        window.localStorage.setItem("k8_acn_theme", this.isDarkTheme ? "dark" : "light");
      } catch {
        // Storage diblokir
      }
      this.applyThemeDom();
      if (this.currentSlice && this.chartOrchestrator) {
        if (this.activeRoute === "overview") {
          this.chartOrchestrator.renderBentoCharts(this.currentSlice, this.isDarkTheme);
        } else if (this.activeRoute === "charts") {
          this.chartOrchestrator.renderStudioCharts(this.currentSlice, this.isDarkTheme);
        }
      }
    });
  }

  private applyThemeDom(): void {
    document.documentElement.classList.toggle("dark", this.isDarkTheme);
    const holder = document.getElementById("icon-theme-btn");
    if (holder) {
      SafeDom.clear(holder);
      holder.appendChild(LucideIconFactory.create(this.isDarkTheme ? "sun" : "moon", 17));
    }
  }
}
