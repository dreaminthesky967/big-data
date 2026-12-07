/**
 * AnalyticsEngine.ts — Mesin Analitik OLAP 4-Dimensi, Repository Terverifikasi, & Layanan Ekspor
 *
 * Kelas di dalam berkas ini:
 * 1. DatamartRepository   : Memuat datamart dari Serverless API / CDN Fallback + verifikasi SHA-256
 * 2. FilterStateStore     : Pengelola state slicer multi-dimensi berbasis pola Observer + sinkronisasi URL
 * 3. OlapCubeEngine       : Mesin agregasi eksak (<1 ms) untuk 1.000.000 siswa (Mean, Std, OLS, Pearson r, Kuartil)
 * 4. SafeCsvExportService : Eksportir laporan CSV ber-BOM UTF-8 dengan proteksi CSV Formula Injection
 */

import type {
  CategoryAggregateItem,
  DatamartPayload,
  DimensionCatalog,
  FilterCriteria,
  IntegrityManifest,
  IntegrityVerificationStatus,
  OlapCell,
  SlicedAnalyticsResult,
} from "../types";
import {
  ClientRateLimiter,
  DeepFreezeGuard,
  InputSanitizer,
  SecurityAuditLog,
  WebCryptoIntegrityVerifier,
} from "./SecuritySuite";

export class DatamartRepository {
  private readonly verifier: WebCryptoIntegrityVerifier;
  private readonly auditLog: SecurityAuditLog;
  private cachedPayload: DatamartPayload | null = null;
  private cachedManifest: IntegrityManifest | null = null;
  private cachedRawBuffer: ArrayBuffer | null = null;
  private latestIntegrity: IntegrityVerificationStatus | null = null;

  constructor(verifier: WebCryptoIntegrityVerifier, auditLog: SecurityAuditLog) {
    this.verifier = verifier;
    this.auditLog = auditLog;
  }

  public async loadVerifiedDatamart(): Promise<{
    payload: DatamartPayload;
    manifest: IntegrityManifest;
    integrity: IntegrityVerificationStatus;
  }> {
    let sourceChannel: IntegrityVerificationStatus["sourceChannel"] =
      "Vercel Serverless API (/api/datamart)";
    let datamartRes: Response;
    let manifestRes: Response;

    try {
      [datamartRes, manifestRes] = await Promise.all([
        fetch("/api/datamart", { headers: { Accept: "application/json" } }),
        fetch("/api/datamart?mode=manifest", { headers: { Accept: "application/json" } }),
      ]);
      const contentType = datamartRes.headers.get("content-type") ?? "";
      if (!datamartRes.ok || !manifestRes.ok || !contentType.includes("application/json")) {
        throw new Error(`API status ${datamartRes.status}`);
      }
    } catch {
      sourceChannel = "Static CDN Fallback (/data)";
      this.auditLog.record(
        "ACCESS",
        "WARN",
        "Mengaktifkan jalur ketersediaan cadangan (Static CDN Fallback /data) sesuai prinsip Availability."
      );
      [datamartRes, manifestRes] = await Promise.all([
        fetch("/data/dashboard_datamart.json"),
        fetch("/data/data_integrity_manifest.json"),
      ]);
      if (!datamartRes.ok || !manifestRes.ok) {
        throw new Error("Gagal memuat berkas datamart baik dari API maupun CDN Fallback.");
      }
    }

    const [datamartBuffer, manifestJson] = await Promise.all([
      datamartRes.arrayBuffer(),
      manifestRes.json() as Promise<IntegrityManifest>,
    ]);

    const serverHeaderSha256 = datamartRes.headers.get("x-data-sha256");
    const rateLimitRemaining = datamartRes.headers.get("x-ratelimit-remaining");

    const integrity = await this.verifier.verifyDatamartBuffer({
      datamartBuffer,
      manifest: manifestJson,
      sourceChannel,
      serverHeaderSha256,
      rateLimitRemaining,
    });

    if (!integrity.verified) {
      throw new Error("Verifikasi integritas SHA-256 gagal! Data ditolak demi keamanan.");
    }

    const decodedText = new TextDecoder("utf-8").decode(datamartBuffer);
    const parsedPayload = JSON.parse(decodedText) as DatamartPayload;

    if (
      !parsedPayload.olapCube ||
      !Array.isArray(parsedPayload.olapCube) ||
      !parsedPayload.dimensions
    ) {
      throw new Error("Skema JSON Datamart tidak valid.");
    }

    this.cachedRawBuffer = datamartBuffer;
    this.cachedPayload = DeepFreezeGuard.freeze(parsedPayload);
    this.cachedManifest = DeepFreezeGuard.freeze(manifestJson);
    this.latestIntegrity = integrity;

    this.auditLog.record(
      "ACCESS",
      "OK",
      `Datamart terkurasi (${parsedPayload.governance.ingestion.rowCount.toLocaleString("id-ID")} entitas) siap disajikan.`
    );

    return {
      payload: this.cachedPayload,
      manifest: this.cachedManifest,
      integrity: this.latestIntegrity,
    };
  }

  public async reverifyInMemory(): Promise<IntegrityVerificationStatus> {
    if (!this.cachedRawBuffer || !this.cachedManifest || !this.latestIntegrity) {
      throw new Error("Datamart belum dimuat.");
    }
    this.latestIntegrity = await this.verifier.verifyDatamartBuffer({
      datamartBuffer: this.cachedRawBuffer,
      manifest: this.cachedManifest,
      sourceChannel: this.latestIntegrity.sourceChannel,
      serverHeaderSha256: this.latestIntegrity.serverHeaderSha256,
      rateLimitRemaining: this.latestIntegrity.rateLimitRemaining,
    });
    return this.latestIntegrity;
  }
}

export class FilterStateStore {
  private criteria: FilterCriteria;
  private readonly catalog: DimensionCatalog;
  private readonly sanitizer: InputSanitizer;
  private readonly listeners = new Set<(criteria: FilterCriteria) => void>();

  constructor(catalog: DimensionCatalog, sanitizer: InputSanitizer) {
    this.catalog = catalog;
    this.sanitizer = sanitizer;
    this.criteria = this.sanitizer.parseSafeUrlCriteria(window.location.search, catalog);
  }

  public getCriteria(): FilterCriteria {
    return this.criteria;
  }

  public updatePartial(patch: Partial<FilterCriteria>): void {
    const next: FilterCriteria = Object.freeze({
      gradeDashboard:
        patch.gradeDashboard !== undefined
          ? this.sanitizer.sanitizeDimensionValue(
              patch.gradeDashboard,
              this.catalog.dashboardGrades,
              "Kategori Nilai"
            )
          : this.criteria.gradeDashboard,
      attendanceGroup:
        patch.attendanceGroup !== undefined
          ? this.sanitizer.sanitizeDimensionValue(
              patch.attendanceGroup,
              this.catalog.attendanceGroups,
              "Kelompok Kehadiran"
            )
          : this.criteria.attendanceGroup,
      participationLevel:
        patch.participationLevel !== undefined
          ? this.sanitizer.sanitizeDimensionValue(
              patch.participationLevel,
              this.catalog.participationLevels,
              "Partisipasi Kelas"
            )
          : this.criteria.participationLevel,
      studyHoursGroup:
        patch.studyHoursGroup !== undefined
          ? this.sanitizer.sanitizeDimensionValue(
              patch.studyHoursGroup,
              this.catalog.studyHoursGroups,
              "Jam Belajar Mandiri"
            )
          : this.criteria.studyHoursGroup,
    });

    this.criteria = next;
    this.syncToUrl(next);
    this.listeners.forEach((fn) => fn(next));
  }

  public resetAll(): void {
    this.updatePartial({
      gradeDashboard: "ALL",
      attendanceGroup: "ALL",
      participationLevel: "ALL",
      studyHoursGroup: "ALL",
    });
  }

  public subscribe(listener: (criteria: FilterCriteria) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private syncToUrl(state: FilterCriteria): void {
    const params = new URLSearchParams();
    if (state.gradeDashboard !== "ALL") params.set("grade", state.gradeDashboard);
    if (state.attendanceGroup !== "ALL") params.set("att", state.attendanceGroup);
    if (state.participationLevel !== "ALL") params.set("part", state.participationLevel);
    if (state.studyHoursGroup !== "ALL") params.set("study", state.studyHoursGroup);

    const qs = params.toString();
    const nextUrl = qs ? `${window.location.pathname}?${qs}` : window.location.pathname;
    window.history.replaceState(null, "", nextUrl);
  }
}

export class OlapCubeEngine {
  private readonly datamart: DatamartPayload;
  private readonly totalPopulation: number;

  constructor(datamart: DatamartPayload) {
    this.datamart = datamart;
    this.totalPopulation = datamart.governance.ingestion.rowCount;
  }

  public slice(criteria: FilterCriteria): SlicedAnalyticsResult {
    const { dimensions, olapCube, exactMedians, hourlyCurve, scatterSamples } = this.datamart;
    const isFiltered =
      criteria.gradeDashboard !== "ALL" ||
      criteria.attendanceGroup !== "ALL" ||
      criteria.participationLevel !== "ALL" ||
      criteria.studyHoursGroup !== "ALL";

    const matchingCells: OlapCell[] = [];
    for (const cell of olapCube) {
      if (criteria.gradeDashboard !== "ALL" && cell.gd !== criteria.gradeDashboard) continue;
      if (criteria.attendanceGroup !== "ALL" && cell.att !== criteria.attendanceGroup) continue;
      if (criteria.participationLevel !== "ALL" && cell.part !== criteria.participationLevel) continue;
      if (criteria.studyHoursGroup !== "ALL" && cell.study !== criteria.studyHoursGroup) continue;
      matchingCells.push(cell);
    }

    const binCount = dimensions.histogramBinEdges.length - 1;
    const histCounts = new Array<number>(binCount).fill(0);
    const histLabels: string[] = [];
    for (let i = 0; i < binCount; i += 1) {
      const low = dimensions.histogramBinEdges[i];
      const high = dimensions.histogramBinEdges[i + 1];
      histLabels.push(`${low.toFixed(0)}–${high.toFixed(0)}`);
    }

    let n = 0;
    let iqrExt = 0;
    let sumScore = 0;
    let sumScoreSq = 0;
    let minScore = Number.POSITIVE_INFINITY;
    let maxScore = Number.NEGATIVE_INFINITY;
    let sumStudy = 0;
    let sumStudySq = 0;
    let sumStudyScore = 0;
    let sumAtt = 0;
    let sumAttSq = 0;
    let sumAttScore = 0;
    let sumPart = 0;
    let sumPartSq = 0;
    let sumPartScore = 0;

    const gdAcc = this.initBucketMap(dimensions.dashboardGrades);
    const gAcc = this.initBucketMap(dimensions.grades);
    const partAcc = this.initBucketMap(dimensions.participationLevels);
    const attAcc = this.initBucketMap(dimensions.attendanceGroups);
    const studyAcc = this.initBucketMap(dimensions.studyHoursGroups);

    for (const c of matchingCells) {
      n += c.n;
      iqrExt += c.iqrExt;
      sumScore += c.sumScore;
      sumScoreSq += c.sumScoreSq;
      if (c.minScore < minScore) minScore = c.minScore;
      if (c.maxScore > maxScore) maxScore = c.maxScore;

      sumStudy += c.sumStudy;
      sumStudySq += c.sumStudySq;
      sumStudyScore += c.sumStudyScore;

      sumAtt += c.sumAtt;
      sumAttSq += c.sumAttSq;
      sumAttScore += c.sumAttScore;

      sumPart += c.sumPart;
      sumPartSq += c.sumPartSq;
      sumPartScore += c.sumPartScore;

      for (let b = 0; b < binCount; b += 1) {
        histCounts[b] += c.hist[b] ?? 0;
      }

      this.accumulateBucket(gdAcc, c.gd, c.n, c.sumScore);
      this.accumulateBucket(gAcc, c.g, c.n, c.sumScore);
      this.accumulateBucket(partAcc, c.part, c.n, c.sumScore);
      this.accumulateBucket(attAcc, c.att, c.n, c.sumScore);
      this.accumulateBucket(studyAcc, c.study, c.n, c.sumScore);
    }

    if (n === 0) {
      return this.buildEmptyResult(criteria, isFiltered, histLabels, histCounts, dimensions);
    }

    const meanScore = sumScore / n;
    const varianceScore = n > 1 ? Math.max(0, (sumScoreSq - (sumScore * sumScore) / n) / (n - 1)) : 0;
    const stdScore = Math.sqrt(varianceScore);

    const meanStudy = sumStudy / n;
    const meanAtt = sumAtt / n;
    const meanPart = sumPart / n;

    const regStudy = OlapCubeEngine.computeCorrelationAndOls(
      n,
      sumStudy,
      sumStudySq,
      sumScore,
      sumScoreSq,
      sumStudyScore
    );
    const regAtt = OlapCubeEngine.computeCorrelationAndOls(
      n,
      sumAtt,
      sumAttSq,
      sumScore,
      sumScoreSq,
      sumAttScore
    );
    const regPart = OlapCubeEngine.computeCorrelationAndOls(
      n,
      sumPart,
      sumPartSq,
      sumScore,
      sumScoreSq,
      sumPartScore
    );

    const q1Score = OlapCubeEngine.interpolateQuantile(
      histCounts,
      dimensions.histogramBinEdges,
      n,
      0.25
    );
    const q3Score = OlapCubeEngine.interpolateQuantile(
      histCounts,
      dimensions.histogramBinEdges,
      n,
      0.75
    );

    let medianScore = OlapCubeEngine.interpolateQuantile(
      histCounts,
      dimensions.histogramBinEdges,
      n,
      0.5
    );
    if (criteria.participationLevel === "ALL" && criteria.studyHoursGroup === "ALL") {
      const exactKey = `${criteria.gradeDashboard}|${criteria.attendanceGroup}`;
      if (exactMedians[exactKey] !== undefined) {
        medianScore = exactMedians[exactKey];
      }
    }

    // Filter sampel scatter teranonimisasi (maksimum 600 titik agar ringan & tajam)
    const filteredScatter: { x: number; y: number; grade: string }[] = [];
    for (const s of scatterSamples) {
      const [studyVal, , , scoreVal, , gdVal, attVal, partVal, studyGrpVal] = s;
      if (criteria.gradeDashboard !== "ALL" && gdVal !== criteria.gradeDashboard) continue;
      if (criteria.attendanceGroup !== "ALL" && attVal !== criteria.attendanceGroup) continue;
      if (criteria.participationLevel !== "ALL" && partVal !== criteria.participationLevel) continue;
      if (criteria.studyHoursGroup !== "ALL" && studyGrpVal !== criteria.studyHoursGroup) continue;
      filteredScatter.push({ x: studyVal, y: scoreVal, grade: gdVal });
      if (filteredScatter.length >= 600) break;
    }

    // Kurva rata-rata aktual per jam bulat (0..40)
    const hourlyCurvePoints: { x: number; y: number }[] = [];
    if (criteria.participationLevel === "ALL" && criteria.studyHoursGroup === "ALL") {
      const hrMap = new Map<number, { cnt: number; sum: number }>();
      for (const [gdK, attK, hrBin, cntVal, sumVal] of hourlyCurve) {
        if (criteria.gradeDashboard !== "ALL" && gdK !== criteria.gradeDashboard) continue;
        if (criteria.attendanceGroup !== "ALL" && attK !== criteria.attendanceGroup) continue;
        const prev = hrMap.get(hrBin) ?? { cnt: 0, sum: 0 };
        prev.cnt += cntVal;
        prev.sum += sumVal;
        hrMap.set(hrBin, prev);
      }
      for (const hr of Array.from(hrMap.keys()).sort((a, b) => a - b)) {
        const item = hrMap.get(hr)!;
        if (item.cnt >= 3) {
          hourlyCurvePoints.push({ x: hr, y: Math.round((item.sum / item.cnt) * 100) / 100 });
        }
      }
    }

    return {
      criteria,
      isFiltered,
      totalPopulation: this.totalPopulation,
      studentCount: n,
      populationSharePct: (n / this.totalPopulation) * 100,
      iqrExtremeCount: iqrExt,
      iqrExtremePct: (iqrExt / n) * 100,
      meanScore,
      medianScore,
      q1Score,
      q3Score,
      stdScore,
      minScore,
      maxScore,
      meanAttendance: meanAtt,
      meanStudyHours: meanStudy,
      meanParticipation: meanPart,
      pearsonStudyScore: regStudy.r,
      rSquaredStudyScorePct: regStudy.r * regStudy.r * 100,
      olsSlope: regStudy.slope,
      olsIntercept: regStudy.intercept,
      pearsonAttScore: regAtt.r,
      pearsonPartScore: regPart.r,
      histogramLabels: histLabels,
      histogramCounts: histCounts,
      histogramBinEdges: dimensions.histogramBinEdges,
      gradeDashboardBreakdown: this.finalizeBuckets(dimensions.dashboardGrades, gdAcc, n),
      gradeFullBreakdown: this.finalizeBuckets(dimensions.grades, gAcc, n),
      participationBreakdown: this.finalizeBuckets(dimensions.participationLevels, partAcc, n),
      attendanceBreakdown: this.finalizeBuckets(dimensions.attendanceGroups, attAcc, n),
      studyHoursBreakdown: this.finalizeBuckets(dimensions.studyHoursGroups, studyAcc, n),
      scatterPoints: filteredScatter,
      hourlyCurvePoints,
    };
  }

  private initBucketMap(keys: readonly string[]): Map<string, { count: number; sumScore: number }> {
    const map = new Map<string, { count: number; sumScore: number }>();
    for (const key of keys) {
      map.set(key, { count: 0, sumScore: 0 });
    }
    return map;
  }

  private accumulateBucket(
    map: Map<string, { count: number; sumScore: number }>,
    key: string,
    count: number,
    sumScore: number
  ): void {
    const item = map.get(key);
    if (item) {
      item.count += count;
      item.sumScore += sumScore;
    }
  }

  private finalizeBuckets(
    orderedKeys: readonly string[],
    map: Map<string, { count: number; sumScore: number }>,
    totalN: number
  ): CategoryAggregateItem[] {
    return orderedKeys.map((label) => {
      const b = map.get(label) ?? { count: 0, sumScore: 0 };
      return {
        label,
        count: b.count,
        percentage: totalN > 0 ? (b.count / totalN) * 100 : 0,
        meanScore: b.count > 0 ? b.sumScore / b.count : 0,
      };
    });
  }

  private static computeCorrelationAndOls(
    n: number,
    sumX: number,
    sumX2: number,
    sumY: number,
    sumY2: number,
    sumXY: number
  ): { r: number; slope: number; intercept: number } {
    if (n < 3) {
      return { r: 0, slope: 0, intercept: n > 0 ? sumY / n : 0 };
    }
    const ssX = sumX2 - (sumX * sumX) / n;
    const ssY = sumY2 - (sumY * sumY) / n;
    const ssXY = sumXY - (sumX * sumY) / n;
    if (ssX <= 1e-9 || ssY <= 1e-9) {
      return { r: 0, slope: 0, intercept: sumY / n };
    }
    const r = Math.max(-1, Math.min(1, ssXY / Math.sqrt(ssX * ssY)));
    const slope = ssXY / ssX;
    const intercept = sumY / n - slope * (sumX / n);
    return { r, slope, intercept };
  }

  private static interpolateQuantile(
    counts: readonly number[],
    edges: readonly number[],
    totalN: number,
    q: number
  ): number {
    if (totalN <= 0) return 0;
    const targetRank = totalN * q;
    let cumulative = 0;
    for (let i = 0; i < counts.length; i += 1) {
      const binCount = counts[i];
      if (cumulative + binCount >= targetRank && binCount > 0) {
        const low = edges[i];
        const width = edges[i + 1] - low;
        const fraction = (targetRank - cumulative) / binCount;
        return Math.round((low + fraction * width) * 100) / 100;
      }
      cumulative += binCount;
    }
    return edges[edges.length - 1];
  }

  private buildEmptyResult(
    criteria: FilterCriteria,
    isFiltered: boolean,
    histLabels: readonly string[],
    histCounts: readonly number[],
    dimensions: DimensionCatalog
  ): SlicedAnalyticsResult {
    const emptyOf = (keys: readonly string[]) =>
      keys.map((label) => ({ label, count: 0, percentage: 0, meanScore: 0 }));
    return {
      criteria,
      isFiltered,
      totalPopulation: this.totalPopulation,
      studentCount: 0,
      populationSharePct: 0,
      iqrExtremeCount: 0,
      iqrExtremePct: 0,
      meanScore: 0,
      medianScore: 0,
      q1Score: 0,
      q3Score: 0,
      stdScore: 0,
      minScore: 0,
      maxScore: 0,
      meanAttendance: 0,
      meanStudyHours: 0,
      meanParticipation: 0,
      pearsonStudyScore: 0,
      rSquaredStudyScorePct: 0,
      olsSlope: 0,
      olsIntercept: 0,
      pearsonAttScore: 0,
      pearsonPartScore: 0,
      histogramLabels: histLabels,
      histogramCounts: histCounts,
      histogramBinEdges: dimensions.histogramBinEdges,
      gradeDashboardBreakdown: emptyOf(dimensions.dashboardGrades),
      gradeFullBreakdown: emptyOf(dimensions.grades),
      participationBreakdown: emptyOf(dimensions.participationLevels),
      attendanceBreakdown: emptyOf(dimensions.attendanceGroups),
      studyHoursBreakdown: emptyOf(dimensions.studyHoursGroups),
      scatterPoints: [],
      hourlyCurvePoints: [],
    };
  }
}

export class SafeCsvExportService {
  private readonly sanitizer: InputSanitizer;
  private readonly rateLimiter: ClientRateLimiter;
  private readonly auditLog: SecurityAuditLog;

  constructor(
    sanitizer: InputSanitizer,
    rateLimiter: ClientRateLimiter,
    auditLog: SecurityAuditLog
  ) {
    this.sanitizer = sanitizer;
    this.rateLimiter = rateLimiter;
    this.auditLog = auditLog;
  }

  public exportSlicedSummary(slice: SlicedAnalyticsResult): boolean {
    if (!this.rateLimiter.allowAction("export_csv", 8, 30_000)) {
      return false;
    }

    const headers = ["Dimensi", "Segmen", "Jumlah_Siswa", "Proporsi_Persen", "Rata_Rata_Nilai"];
    const rows: (string | number)[][] = [
      [
        "RINGKASAN_KPI",
        `Filter(Grade=${slice.criteria.gradeDashboard}; Kehadiran=${slice.criteria.attendanceGroup}; Partisipasi=${slice.criteria.participationLevel}; Belajar=${slice.criteria.studyHoursGroup})`,
        slice.studentCount,
        Number(slice.populationSharePct.toFixed(2)),
        Number(slice.meanScore.toFixed(2)),
      ],
    ];

    const appendGroup = (dimName: string, items: readonly CategoryAggregateItem[]) => {
      for (const item of items) {
        rows.push([
          dimName,
          item.label,
          item.count,
          Number(item.percentage.toFixed(2)),
          Number(item.meanScore.toFixed(2)),
        ]);
      }
    };

    appendGroup("Kategori_Nilai", slice.gradeDashboardBreakdown);
    appendGroup("Partisipasi_Kelas", slice.participationBreakdown);
    appendGroup("Tingkat_Kehadiran", slice.attendanceBreakdown);
    appendGroup("Jam_Belajar_Mandiri", slice.studyHoursBreakdown);

    this.triggerDownload("ringkasan_dashboard_performa_siswa_kelompok8", headers, rows);
    return true;
  }

  public exportBiCube(datamart: DatamartPayload): boolean {
    if (!this.rateLimiter.allowAction("export_csv", 8, 30_000)) {
      return false;
    }

    const headers = [
      "grade_dashboard",
      "grade",
      "attendance_group",
      "participation_level",
      "study_hours_group",
      "student_count",
      "iqr_extreme_count",
      "mean_total_score",
      "mean_study_hours",
      "mean_attendance",
      "mean_participation",
    ];

    const rows = datamart.olapCube.map((c) => [
      c.gd,
      c.g,
      c.att,
      c.part,
      c.study,
      c.n,
      c.iqrExt,
      Number((c.sumScore / c.n).toFixed(2)),
      Number((c.sumStudy / c.n).toFixed(2)),
      Number((c.sumAtt / c.n).toFixed(2)),
      Number((c.sumPart / c.n).toFixed(2)),
    ]);

    this.triggerDownload("student_performance_bi_cube_kelompok8", headers, rows);
    return true;
  }

  private triggerDownload(
    baseFileName: string,
    headers: readonly string[],
    rows: readonly (readonly (string | number | boolean)[])[]
  ): void {
    const safeName = `${InputSanitizer.sanitizeFileName(baseFileName)}.csv`;
    const csvLines = [
      headers.map((h) => this.sanitizer.sanitizeCsvCell(h)).join(","),
      ...rows.map((r) => r.map((cell) => this.sanitizer.sanitizeCsvCell(cell)).join(",")),
    ];
    const bomUtf8 = `\uFEFF${csvLines.join("\r\n")}`;
    const blob = new Blob([bomUtf8], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);

    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = safeName;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    setTimeout(() => URL.revokeObjectURL(url), 1000);

    this.auditLog.record(
      "EXPORT",
      "OK",
      `Berkas '${safeName}' (${rows.length} baris) diekspor dengan sanitasi CSV Formula Guard.`
    );
  }
}
