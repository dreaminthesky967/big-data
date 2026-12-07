/**
 * Kontrak Tipe Data, Model Domain Analitik, & Kontrak RBAC Role Admin
 * Dashboard Analitik Performa Akademik Siswa — Kelompok 8 SK UNSRI
 */

export type UserRole = "viewer" | "admin";

export type AppRouteId =
  | "overview"
  | "charts"
  | "statistics"
  | "admin-logs"
  | "admin-security";

export interface AuthSessionState {
  readonly authenticated: boolean;
  readonly role: UserRole;
  readonly user: {
    readonly username: string;
    readonly displayName: string;
    readonly roleLabel: string;
  };
  readonly expiresAtIso: string | null;
}

export interface ServerAuditLogItem {
  readonly id: string;
  readonly timestampIso: string;
  readonly actor: string;
  readonly maskedIp: string;
  readonly endpoint: string;
  readonly method: string;
  readonly category: string;
  readonly status: "OK" | "WARN" | "BLOCKED";
  readonly detail: string;
}

export interface AdminLogsApiResponse {
  readonly roleVerified: "admin";
  readonly adminUser: string;
  readonly sessionExpiresAtIso: string;
  readonly apiSeparation: {
    readonly publicDataEndpoint: string;
    readonly authEndpoint: string;
    readonly adminLogsEndpoint: string;
  };
  readonly serverIntegrity: {
    readonly verified: boolean;
    readonly datamartSha256: string;
    readonly rawSourceSha256: string;
    readonly datamartSizeKB: number;
  };
  readonly totalMatched: number;
  readonly totalStored: number;
  readonly items: readonly ServerAuditLogItem[];
  readonly metrics: {
    readonly publicApiHits: number;
    readonly adminApiHits: number;
    readonly authSuccessCount: number;
    readonly authFailureCount: number;
    readonly blockedRequestsCount: number;
  };
}

export interface TeamMember {
  readonly name: string;
  readonly nim: string;
}

export interface ProjectInfo {
  readonly title: string;
  readonly shortTitle: string;
  readonly course: string;
  readonly lecturer: string;
  readonly department: string;
  readonly university: string;
  readonly year: number;
  readonly groupName: string;
  readonly architecture: string;
  readonly members: readonly TeamMember[];
}

export interface DimensionCatalog {
  readonly grades: readonly string[];
  readonly dashboardGrades: readonly string[];
  readonly attendanceGroups: readonly string[];
  readonly participationLevels: readonly string[];
  readonly studyHoursGroups: readonly string[];
  readonly histogramBinEdges: readonly number[];
  readonly paletteGradeFull: Readonly<Record<string, string>>;
  readonly paletteGradeDashboard: Readonly<Record<string, string>>;
}

export interface IngestionGovernance {
  readonly fileName: string;
  readonly storageZone: string;
  readonly accessMode: string;
  readonly fileSizeBytes: number;
  readonly fileSizeMB: number;
  readonly fileSizeMiB: number;
  readonly rawMemoryMiB: number;
  readonly rowCount: number;
  readonly columnCount: number;
  readonly ingestionSeconds: number;
  readonly sha256: string;
}

export interface SecurityGovernance {
  readonly schemaValid: boolean;
  readonly expectedColumnCount: number;
  readonly actualColumnCount: number;
  readonly missingColumns: readonly string[];
  readonly extraColumns: readonly string[];
  readonly piiColumnsDetected: readonly string[];
  readonly piiContentHits: number;
  readonly piiClean: boolean;
  readonly anonymousIdUnique: boolean;
  readonly uniqueEntityCount: number;
  readonly accessPolicy: string;
  readonly deIdentificationMode: string;
  readonly csvInjectionProtection: string;
  readonly olapCellCount: number;
  readonly minCellPopulation: number;
  readonly kAnonymityThreshold: number;
  readonly kAnonymityCompliant: boolean;
  readonly scatterSampleDeIdentified: boolean;
  readonly scatterSampleCount: number;
}

export interface TransformationGovernance {
  readonly rowsBefore: number;
  readonly rowsAfter: number;
  readonly columnsBefore: number;
  readonly columnsAfter: number;
  readonly iqrExtremeFlaggedCount: number;
  readonly iqrExtremeFlaggedPct: number;
  readonly rawMemoryMiB: number;
  readonly curatedMemoryMiB: number;
  readonly memorySavingPct: number;
}

export interface CompletenessRecord {
  readonly column: string;
  readonly dtype: string;
  readonly nonNullCount: number;
  readonly missingCount: number;
  readonly emptyStringCount: number;
  readonly missingPct: number;
  readonly uniqueCount: number;
}

export interface DuplicateAudit {
  readonly totalRows: number;
  readonly fullRowDuplicates: number;
  readonly studentIdDuplicates: number;
  readonly featureValueCombinationsDuplicate: number;
  readonly featureValueCombinationsDuplicatePct: number;
}

export interface OutlierRecord {
  readonly column: string;
  readonly label: string;
  readonly domainMin: number;
  readonly domainMax: number;
  readonly actualMin: number;
  readonly actualMax: number;
  readonly outOfDomainCount: number;
  readonly q1: number;
  readonly median: number;
  readonly q3: number;
  readonly iqr: number;
  readonly lowerFence: number;
  readonly upperFence: number;
  readonly whiskerLow: number;
  readonly whiskerHigh: number;
  readonly iqrOutlierCount: number;
  readonly iqrOutlierPct: number;
}

export interface GradeConsistencyRecord {
  readonly grade: string;
  readonly count: number;
  readonly minScore: number;
  readonly maxScore: number;
  readonly meanScore: number;
  readonly medianScore: number;
}

export interface DescriptiveStatRecord {
  readonly column: string;
  readonly variable: string;
  readonly n: number;
  readonly mean: number;
  readonly std: number;
  readonly min: number;
  readonly q1: number;
  readonly median: number;
  readonly q3: number;
  readonly max: number;
  readonly iqr: number;
  readonly skewness: number;
  readonly kurtosis: number;
}

export interface GradeDistributionRecord {
  readonly grade: string;
  readonly count: number;
  readonly percentage: number;
  readonly cumulativePercentage: number;
  readonly meanScore: number;
  readonly medianScore: number;
  readonly stdScore: number;
  readonly meanStudyHours: number;
  readonly meanAttendance: number;
  readonly meanParticipation: number;
}

export interface BivariateCorrelationRecord {
  readonly column: string;
  readonly variable: string;
  readonly pearsonR: number;
  readonly rSquaredPct: number;
  readonly pearsonP: string;
  readonly spearmanRho: number;
  readonly spearmanP: string;
  readonly significant: boolean;
  readonly interpretation: string;
  readonly olsSlope: number;
  readonly olsIntercept: number;
}

export interface CorrelationReport {
  readonly bivariate: readonly BivariateCorrelationRecord[];
  readonly matrixLabels: readonly string[];
  readonly matrixColumns: readonly string[];
  readonly pearsonMatrix: readonly (readonly number[])[];
  readonly spearmanMatrix: readonly (readonly number[])[];
}

export interface GroupPerformanceRecord {
  readonly group: string;
  readonly count: number;
  readonly populationPct: number;
  readonly meanScore: number;
  readonly medianScore: number;
  readonly stdScore: number;
  readonly gradeAPct: number;
}

export interface SlicerPivotRow {
  readonly gradeDashboard: string;
  readonly segments: Readonly<Record<string, { readonly count: number; readonly meanScore: number }>>;
}

export interface OlapCell {
  readonly gd: string;
  readonly g: string;
  readonly att: string;
  readonly part: string;
  readonly study: string;
  readonly n: number;
  readonly iqrExt: number;
  readonly sumScore: number;
  readonly sumScoreSq: number;
  readonly minScore: number;
  readonly maxScore: number;
  readonly sumStudy: number;
  readonly sumStudySq: number;
  readonly sumStudyScore: number;
  readonly sumAtt: number;
  readonly sumAttSq: number;
  readonly sumAttScore: number;
  readonly sumPart: number;
  readonly sumPartSq: number;
  readonly sumPartScore: number;
  readonly hist: readonly number[];
}

export type HourlyCurveTuple = readonly [string, string, number, number, number];

export type ScatterSampleTuple = readonly [
  number,
  number,
  number,
  number,
  string,
  string,
  string,
  string,
  string,
  number,
];

export interface DatamartPayload {
  readonly schemaVersion: string;
  readonly generatedAtUtc: string;
  readonly projectInfo: ProjectInfo;
  readonly dimensions: DimensionCatalog;
  readonly governance: {
    readonly ingestion: IngestionGovernance;
    readonly security: SecurityGovernance;
    readonly transformation: TransformationGovernance;
  };
  readonly reports: {
    readonly dataQuality: {
      readonly completeness: readonly CompletenessRecord[];
      readonly duplicates: DuplicateAudit;
      readonly outliers: readonly OutlierRecord[];
      readonly gradeConsistency: readonly GradeConsistencyRecord[];
    };
    readonly descriptiveStats: readonly DescriptiveStatRecord[];
    readonly gradeDistribution: readonly GradeDistributionRecord[];
    readonly correlations: CorrelationReport;
    readonly groupedSummaries: {
      readonly studyHours: readonly GroupPerformanceRecord[];
      readonly participation: readonly GroupPerformanceRecord[];
      readonly attendance: readonly GroupPerformanceRecord[];
    };
    readonly slicerPivotMatrix: readonly SlicerPivotRow[];
  };
  readonly exactMedians: Readonly<Record<string, number>>;
  readonly olapCube: readonly OlapCell[];
  readonly hourlyCurve: readonly HourlyCurveTuple[];
  readonly scatterSamples: readonly ScatterSampleTuple[];
}

export interface IntegrityManifest {
  readonly schemaVersion: string;
  readonly generatedAtUtc: string;
  readonly rawSourceFile: string;
  readonly rawSourceSha256: string;
  readonly rawRowCount: number;
  readonly securityCompliance: {
    readonly confidentiality: string;
    readonly integrity: string;
    readonly availability: string;
  };
  readonly artifacts: Readonly<
    Record<
      string,
      {
        readonly sizeBytes: number;
        readonly sizeKB: number;
        readonly sha256: string;
      }
    >
  >;
}

export interface FilterCriteria {
  readonly gradeDashboard: string;
  readonly attendanceGroup: string;
  readonly participationLevel: string;
  readonly studyHoursGroup: string;
}

export interface CategoryAggregateItem {
  readonly label: string;
  readonly count: number;
  readonly percentage: number;
  readonly meanScore: number;
}

export interface SlicedAnalyticsResult {
  readonly criteria: FilterCriteria;
  readonly isFiltered: boolean;
  readonly totalPopulation: number;
  readonly studentCount: number;
  readonly populationSharePct: number;
  readonly iqrExtremeCount: number;
  readonly iqrExtremePct: number;
  readonly meanScore: number;
  readonly medianScore: number;
  readonly q1Score: number;
  readonly q3Score: number;
  readonly stdScore: number;
  readonly minScore: number;
  readonly maxScore: number;
  readonly meanAttendance: number;
  readonly meanStudyHours: number;
  readonly meanParticipation: number;
  readonly pearsonStudyScore: number;
  readonly rSquaredStudyScorePct: number;
  readonly olsSlope: number;
  readonly olsIntercept: number;
  readonly pearsonAttScore: number;
  readonly pearsonPartScore: number;
  readonly histogramLabels: readonly string[];
  readonly histogramCounts: readonly number[];
  readonly histogramBinEdges: readonly number[];
  readonly gradeDashboardBreakdown: readonly CategoryAggregateItem[];
  readonly gradeFullBreakdown: readonly CategoryAggregateItem[];
  readonly participationBreakdown: readonly CategoryAggregateItem[];
  readonly attendanceBreakdown: readonly CategoryAggregateItem[];
  readonly studyHoursBreakdown: readonly CategoryAggregateItem[];
  readonly scatterPoints: readonly { readonly x: number; readonly y: number; readonly grade: string }[];
  readonly hourlyCurvePoints: readonly { readonly x: number; readonly y: number }[];
}

export interface IntegrityVerificationStatus {
  readonly verified: boolean;
  readonly sourceChannel: "Vercel Serverless API (/api/datamart)" | "Static CDN Fallback (/data)";
  readonly computedSha256: string;
  readonly expectedManifestSha256: string;
  readonly serverHeaderSha256: string | null;
  readonly rawDatasetSha256: string;
  readonly verifiedAtIso: string;
  readonly payloadSizeKB: number;
  readonly rateLimitRemaining: string | null;
}

export interface SecurityEventEntry {
  readonly timestampIso: string;
  readonly category: "INTEGRITY" | "SANITIZATION" | "RATE_LIMIT" | "ACCESS" | "EXPORT" | "AUTH" | "RBAC";
  readonly status: "OK" | "WARN" | "BLOCKED";
  readonly detail: string;
}
