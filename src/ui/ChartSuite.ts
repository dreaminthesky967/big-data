/**
 * ChartSuite.ts — Hierarki Kelas Visualisasi OOP Berbasis Chart.js v4
 * Dilengkapi adaptasi otomatis Desktop <-> Mobile (orientasi legenda, kepadatan sumbu, & ukuran font).
 */

import {
  ArcElement,
  BarController,
  BarElement,
  CategoryScale,
  Chart,
  type ChartConfiguration,
  type ChartType,
  DoughnutController,
  Legend,
  LinearScale,
  LineController,
  LineElement,
  type Plugin,
  PointElement,
  ScatterController,
  Tooltip,
} from "chart.js";
import type { DimensionCatalog, SlicedAnalyticsResult } from "../types";

Chart.register(
  ArcElement,
  BarController,
  BarElement,
  CategoryScale,
  DoughnutController,
  Legend,
  LinearScale,
  LineController,
  LineElement,
  PointElement,
  ScatterController,
  Tooltip
);

export interface ChartThemeTokens {
  readonly isDark: boolean;
  readonly isMobile: boolean;
  readonly primary: string;
  readonly primarySoft: string;
  readonly primaryMuted: string;
  readonly chart1: string;
  readonly chart2: string;
  readonly chart3: string;
  readonly chart4: string;
  readonly chart5: string;
  readonly textPrimary: string;
  readonly textMuted: string;
  readonly gridColor: string;
  readonly surfaceColor: string;
  readonly tooltipBg: string;
}

export class ChartThemeFactory {
  public static create(isDark: boolean, isMobile = window.innerWidth < 640): ChartThemeTokens {
    if (isDark) {
      return {
        isDark: true,
        isMobile,
        primary: "#6366F1",
        primarySoft: "rgba(99, 102, 241, 0.65)",
        primaryMuted: "rgba(99, 102, 241, 0.28)",
        chart1: "#6366F1",
        chart2: "#10B981",
        chart3: "#F59E0B",
        chart4: "#A855F7",
        chart5: "#F43F5E",
        textPrimary: "#FAFAFA",
        textMuted: "#A1A1AA",
        gridColor: "rgba(255, 255, 255, 0.08)",
        surfaceColor: "#18181B",
        tooltipBg: "#09090B",
      };
    }
    return {
      isDark: false,
      isMobile,
      primary: "#18181B",
      primarySoft: "rgba(24, 24, 27, 0.65)",
      primaryMuted: "rgba(24, 24, 27, 0.22)",
      chart1: "#EA580C",
      chart2: "#0D9488",
      chart3: "#2B5266",
      chart4: "#EAB308",
      chart5: "#F59E0B",
      textPrimary: "#09090B",
      textMuted: "#71717A",
      gridColor: "rgba(24, 24, 27, 0.07)",
      surfaceColor: "#FFFFFF",
      tooltipBg: "#18181B",
    };
  }
}

export abstract class BaseChartWidget {
  protected readonly canvas: HTMLCanvasElement;
  protected chart: { destroy(): void } | null = null;

  constructor(canvasId: string) {
    const el = document.getElementById(canvasId);
    if (!(el instanceof HTMLCanvasElement)) {
      throw new Error(`Elemen canvas '#${canvasId}' tidak ditemukan.`);
    }
    this.canvas = el;
  }

  public abstract render(slice: SlicedAnalyticsResult, theme: ChartThemeTokens): void;

  public destroy(): void {
    if (this.chart) {
      this.chart.destroy();
      this.chart = null;
    }
  }

  protected mountOrReplace<T extends ChartType>(config: ChartConfiguration<T>): void {
    this.destroy();
    this.chart = new Chart(this.canvas, config);
  }
}

export class BentoGoalDonutChart extends BaseChartWidget {
  public override render(slice: SlicedAnalyticsResult, theme: ChartThemeTokens): void {
    const active = slice.gradeDashboardBreakdown.filter((i) => i.count > 0);
    const shades = [theme.primary, theme.chart2, theme.chart5, theme.chart1];

    const centerPlugin: Plugin<"doughnut"> = {
      id: "bentoDonutCenter",
      afterDraw: (chart) => {
        const meta = chart.getDatasetMeta(0);
        if (!meta.data.length) return;
        const arc = meta.data[0] as unknown as { x: number; y: number };
        const { ctx } = chart;
        ctx.save();
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = theme.textPrimary;
        ctx.font = `600 ${theme.isMobile ? 16 : 18}px Inter, system-ui, sans-serif`;
        ctx.fillText(slice.meanScore.toFixed(2), arc.x, arc.y - 7);
        ctx.fillStyle = theme.textMuted;
        ctx.font = `500 ${theme.isMobile ? 10.5 : 11.5}px Inter, system-ui, sans-serif`;
        ctx.fillText("Rata-rata Skor", arc.x, arc.y + 12);
        ctx.restore();
      },
    };

    this.mountOrReplace({
      type: "doughnut",
      data: {
        labels: active.map((a) => a.label),
        datasets: [
          {
            data: active.map((a) => a.count),
            backgroundColor: active.map((_, idx) => shades[idx % shades.length]),
            borderColor: theme.surfaceColor,
            borderWidth: 2,
            hoverOffset: 4,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "73%",
        animation: { duration: 240 },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: theme.tooltipBg,
            callbacks: {
              label: (ctx) => {
                const v = Number(ctx.parsed ?? 0);
                const pct = slice.studentCount > 0 ? ((v / slice.studentCount) * 100).toFixed(1) : "0";
                return ` ${ctx.label}: ${v.toLocaleString("id-ID")} (${pct}%)`;
              },
            },
          },
        },
      },
      plugins: [centerPlugin],
    });
  }
}

export class ScoreHistogramChart extends BaseChartWidget {
  public override render(slice: SlicedAnalyticsResult, theme: ChartThemeTokens): void {
    const edges = slice.histogramBinEdges;
    const minEdge = edges[0] ?? 0;
    const maxEdge = edges[edges.length - 1] ?? 100;
    const binCount = slice.histogramCounts.length;

    const referenceLinesPlugin: Plugin<"bar"> = {
      id: "histogramReferenceLines",
      afterDatasetsDraw: (chart) => {
        if (slice.studentCount === 0 || binCount === 0) return;
        const { ctx, chartArea } = chart;
        const drawMarker = (scoreVal: number, color: string, dash: number[], label: string, yOffset: number) => {
          const ratio = Math.max(0, Math.min(1, (scoreVal - minEdge) / (maxEdge - minEdge)));
          const xPos = chartArea.left + ratio * (chartArea.right - chartArea.left);

          ctx.save();
          ctx.beginPath();
          ctx.setLineDash(dash);
          ctx.lineWidth = theme.isMobile ? 1.6 : 2;
          ctx.strokeStyle = color;
          ctx.moveTo(xPos, chartArea.top);
          ctx.lineTo(xPos, chartArea.bottom);
          ctx.stroke();

          ctx.setLineDash([]);
          ctx.font = `600 ${theme.isMobile ? 9.5 : 11}px Inter, system-ui, sans-serif`;
          const textWidth = ctx.measureText(label).width;
          const badgeX = Math.min(
            chartArea.right - textWidth - 10,
            Math.max(chartArea.left + 3, xPos - (textWidth + 8) / 2)
          );
          const badgeY = chartArea.top + yOffset;

          ctx.fillStyle = color;
          ctx.beginPath();
          ctx.roundRect(badgeX, badgeY, textWidth + 8, theme.isMobile ? 16 : 18, 4);
          ctx.fill();

          ctx.fillStyle = "#FFFFFF";
          ctx.textBaseline = "middle";
          ctx.fillText(label, badgeX + 4, badgeY + (theme.isMobile ? 8 : 9));
          ctx.restore();
        };

        drawMarker(slice.meanScore, theme.chart1, [5, 4], `Mean ${slice.meanScore.toFixed(1)}`, 5);
        drawMarker(slice.medianScore, theme.chart2, [3, 3], `Med ${slice.medianScore.toFixed(1)}`, theme.isMobile ? 24 : 27);
      },
    };

    this.mountOrReplace({
      type: "bar",
      data: {
        labels: [...slice.histogramLabels],
        datasets: [
          {
            label: "Jumlah Siswa",
            data: [...slice.histogramCounts],
            backgroundColor: theme.primary,
            hoverBackgroundColor: theme.chart2,
            borderColor: theme.surfaceColor,
            borderWidth: 1,
            borderRadius: 3,
            barPercentage: 0.96,
            categoryPercentage: 0.94,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 240 },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: theme.tooltipBg,
            callbacks: {
              title: (items) => `Rentang Nilai: ${items[0]?.label ?? ""}`,
              label: (ctx) => {
                const cnt = Number(ctx.parsed.y ?? 0);
                const pct = slice.studentCount > 0 ? ((cnt / slice.studentCount) * 100).toFixed(2) : "0";
                return ` ${cnt.toLocaleString("id-ID")} siswa (${pct}%)`;
              },
            },
          },
        },
        scales: {
          x: {
            ticks: {
              color: theme.textMuted,
              font: { size: theme.isMobile ? 10 : 11 },
              maxRotation: theme.isMobile ? 0 : 45,
              autoSkip: true,
              maxTicksLimit: theme.isMobile ? 6 : 10,
            },
            grid: { display: false },
            title: { display: !theme.isMobile, text: "Nilai Akhir (0 – 100)", color: theme.textMuted },
          },
          y: {
            ticks: {
              color: theme.textMuted,
              font: { size: theme.isMobile ? 10 : 11 },
              maxTicksLimit: theme.isMobile ? 5 : 7,
              callback: (v) => {
                const n = Number(v);
                if (theme.isMobile && n >= 1000) return `${(n / 1000).toFixed(0)}k`;
                return n.toLocaleString("id-ID");
              },
            },
            grid: { color: theme.gridColor },
          },
        },
      },
      plugins: [referenceLinesPlugin],
    });
  }
}

export class GradeDonutChart extends BaseChartWidget {
  private readonly palette: Readonly<Record<string, string>>;

  constructor(canvasId: string, catalog: DimensionCatalog) {
    super(canvasId);
    this.palette = catalog.paletteGradeDashboard;
  }

  public override render(slice: SlicedAnalyticsResult, theme: ChartThemeTokens): void {
    const activeItems = slice.gradeDashboardBreakdown.filter((item) => item.count > 0);
    const labels = activeItems.map((i) => i.label);
    const counts = activeItems.map((i) => i.count);
    const colors = activeItems.map((i) => this.palette[i.label] ?? theme.primary);

    const centerTextPlugin: Plugin<"doughnut"> = {
      id: "donutCenterText",
      afterDraw: (chart) => {
        const meta = chart.getDatasetMeta(0);
        if (!meta.data.length) return;
        const firstArc = meta.data[0] as unknown as { x: number; y: number };
        const { ctx } = chart;

        ctx.save();
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = theme.textMuted;
        ctx.font = `600 ${theme.isMobile ? 9.5 : 10.5}px Inter, system-ui, sans-serif`;
        ctx.fillText("POPULASI", firstArc.x, firstArc.y - 12);

        ctx.fillStyle = theme.textPrimary;
        ctx.font = `700 ${theme.isMobile ? 13.5 : 15}px Inter, system-ui, sans-serif`;
        const compactCount =
          slice.studentCount >= 1_000_000
            ? "1,00 Jt"
            : slice.studentCount.toLocaleString("id-ID");
        ctx.fillText(compactCount, firstArc.x, firstArc.y + 4);

        ctx.fillStyle = theme.textMuted;
        ctx.font = `500 ${theme.isMobile ? 9.5 : 10.5}px Inter, system-ui, sans-serif`;
        ctx.fillText("Siswa", firstArc.x, firstArc.y + 19);
        ctx.restore();
      },
    };

    this.mountOrReplace({
      type: "doughnut",
      data: {
        labels,
        datasets: [
          {
            data: counts,
            backgroundColor: colors,
            borderColor: theme.surfaceColor,
            borderWidth: 2.5,
            hoverOffset: 5,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "63%",
        animation: { duration: 240 },
        plugins: {
          legend: {
            position: "bottom",
            labels: {
              color: theme.textPrimary,
              boxWidth: 10,
              padding: theme.isMobile ? 10 : 12,
              font: { size: theme.isMobile ? 10.5 : 11.5, weight: 600 },
              generateLabels: (chart) => {
                const ds = chart.data.datasets[0];
                return (chart.data.labels ?? []).map((lbl, idx) => {
                  const val = Number(ds.data[idx] ?? 0);
                  const pct = slice.studentCount > 0 ? ((val / slice.studentCount) * 100).toFixed(1) : "0.0";
                  const bg = Array.isArray(ds.backgroundColor) ? ds.backgroundColor[idx] : theme.primary;
                  return {
                    text: `${String(lbl)} (${pct}%)`,
                    fillStyle: String(bg),
                    strokeStyle: theme.surfaceColor,
                    fontColor: theme.textPrimary,
                    lineWidth: 1,
                    index: idx,
                  };
                });
              },
            },
          },
          tooltip: {
            backgroundColor: theme.tooltipBg,
            callbacks: {
              label: (ctx) => {
                const val = Number(ctx.parsed ?? 0);
                const pct = slice.studentCount > 0 ? ((val / slice.studentCount) * 100).toFixed(2) : "0";
                return ` ${val.toLocaleString("id-ID")} siswa (${pct}%)`;
              },
            },
          },
        },
      },
      plugins: [centerTextPlugin],
    });
  }
}

export class ParticipationBarChart extends BaseChartWidget {
  public override render(slice: SlicedAnalyticsResult, theme: ChartThemeTokens): void {
    const items = slice.participationBreakdown;
    const shortMobileLabels: Record<string, string> = {
      Rendah: "Rendah",
      Sedang: "Sedang",
      Tinggi: "Tinggi",
      "Sangat Tinggi": theme.isMobile ? "Sgt Tinggi" : "Sangat Tinggi",
    };

    const barValuePlugin: Plugin<"bar"> = {
      id: "partBarLabels",
      afterDatasetsDraw: (chart) => {
        const { ctx } = chart;
        const meta = chart.getDatasetMeta(0);
        ctx.save();
        ctx.fillStyle = theme.textPrimary;
        ctx.font = `600 ${theme.isMobile ? 10 : 11}px Inter, system-ui, sans-serif`;
        ctx.textAlign = "center";
        meta.data.forEach((bar, index) => {
          const val = items[index]?.meanScore ?? 0;
          if (val > 0) ctx.fillText(val.toFixed(1), bar.x, bar.y - 6);
        });
        ctx.restore();
      },
    };

    this.mountOrReplace({
      type: "bar",
      data: {
        labels: items.map((i) => shortMobileLabels[i.label] ?? i.label),
        datasets: [
          {
            label: "Rata-rata Nilai Akhir",
            data: items.map((i) => Number(i.meanScore.toFixed(2))),
            backgroundColor: [theme.primaryMuted, theme.primarySoft, theme.chart2, theme.primary],
            borderRadius: 6,
            maxBarThickness: theme.isMobile ? 34 : 44,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 240 },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: theme.tooltipBg,
            callbacks: {
              label: (ctx) => {
                const row = items[ctx.dataIndex];
                return [
                  ` Rata-rata Nilai: ${row.meanScore.toFixed(2)}`,
                  ` Populasi: ${row.count.toLocaleString("id-ID")} siswa (${row.percentage.toFixed(1)}%)`,
                ];
              },
            },
          },
        },
        scales: {
          x: {
            ticks: { color: theme.textPrimary, font: { size: theme.isMobile ? 10.5 : 11.5, weight: 500 } },
            grid: { display: false },
          },
          y: {
            min: 0,
            max: 108,
            ticks: { color: theme.textMuted, font: { size: theme.isMobile ? 10 : 11 } },
            grid: { color: theme.gridColor },
          },
        },
      },
      plugins: [barValuePlugin],
    });
  }
}

export class StudyScatterRegressionChart extends BaseChartWidget {
  public override render(slice: SlicedAnalyticsResult, theme: ChartThemeTokens): void {
    const regressionPoints: { x: number; y: number }[] = [];
    if (slice.studentCount > 2 && Math.abs(slice.olsSlope) > 1e-6) {
      for (let x = 0; x <= 40; x += 2) {
        const y = Math.max(0, Math.min(104, slice.olsSlope * x + slice.olsIntercept));
        regressionPoints.push({ x, y: Math.round(y * 100) / 100 });
      }
    }

    // Pada mobile, kurangi kepadatan titik sampel (maks 280 titik) agar GPU ponsel ringan & tajam
    const visiblePoints = theme.isMobile ? slice.scatterPoints.slice(0, 280) : slice.scatterPoints;

    const datasets: ChartConfiguration<"scatter" | "line">["data"]["datasets"] = [
      {
        type: "scatter",
        label: theme.isMobile ? `Sampel (n=${visiblePoints.length})` : `Sampel Teranonimisasi (n=${visiblePoints.length})`,
        data: visiblePoints.map((p) => ({ x: p.x, y: p.y })),
        backgroundColor: theme.isDark ? "rgba(99, 102, 241, 0.52)" : "rgba(24, 24, 27, 0.42)",
        pointRadius: theme.isMobile ? 2.8 : 3.4,
        pointHoverRadius: 5.5,
        order: 3,
      },
    ];

    if (regressionPoints.length > 0) {
      datasets.push({
        type: "line",
        label: theme.isMobile
          ? `Regresi (r=${slice.pearsonStudyScore.toFixed(2)})`
          : `Regresi OLS (y = ${slice.olsSlope.toFixed(2)}x + ${slice.olsIntercept.toFixed(1)} | r = ${slice.pearsonStudyScore.toFixed(3)})`,
        data: regressionPoints,
        borderColor: theme.chart1,
        backgroundColor: theme.chart1,
        borderWidth: 2.2,
        borderDash: [6, 4],
        pointRadius: 0,
        tension: 0,
        order: 1,
      });
    }

    if (slice.hourlyCurvePoints.length > 3) {
      datasets.push({
        type: "line",
        label: theme.isMobile ? "Rata-rata / Jam" : "Rata-rata Aktual per Jam (Efek Batas Skor 100)",
        data: [...slice.hourlyCurvePoints],
        borderColor: theme.chart2,
        backgroundColor: theme.chart2,
        borderWidth: 2.1,
        pointRadius: 0,
        tension: 0.25,
        order: 2,
      });
    }

    this.mountOrReplace({
      type: "scatter",
      data: { datasets },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 220 },
        plugins: {
          legend: {
            position: "bottom",
            labels: {
              color: theme.textPrimary,
              boxWidth: theme.isMobile ? 10 : 13,
              padding: theme.isMobile ? 8 : 12,
              font: { size: theme.isMobile ? 10 : 11, weight: 500 },
            },
          },
          tooltip: {
            backgroundColor: theme.tooltipBg,
            callbacks: {
              label: (ctx) =>
                ` Belajar: ${ctx.parsed.x} jam/mgg • Nilai: ${Number(ctx.parsed.y).toFixed(1)}`,
            },
          },
        },
        scales: {
          x: {
            type: "linear",
            min: 0,
            max: 40,
            ticks: { color: theme.textMuted, font: { size: theme.isMobile ? 10 : 11 } },
            grid: { color: theme.gridColor },
            title: {
              display: true,
              text: theme.isMobile ? "Belajar Mandiri (Jam/Mgg)" : "Waktu Belajar Mandiri (Jam / Minggu)",
              color: theme.textMuted,
              font: { size: theme.isMobile ? 10.5 : 11.5 },
            },
          },
          y: {
            min: 5,
            max: 105,
            ticks: { color: theme.textMuted, font: { size: theme.isMobile ? 10 : 11 } },
            grid: { color: theme.gridColor },
            title: { display: !theme.isMobile, text: "Nilai Akhir Siswa", color: theme.textMuted },
          },
        },
      },
    });
  }
}

export class AttendanceHorizontalChart extends BaseChartWidget {
  public override render(slice: SlicedAnalyticsResult, theme: ChartThemeTokens): void {
    const items = slice.attendanceBreakdown;
    const horizLabelPlugin: Plugin<"bar"> = {
      id: "attHorizLabels",
      afterDatasetsDraw: (chart) => {
        const { ctx } = chart;
        const meta = chart.getDatasetMeta(0);
        ctx.save();
        ctx.fillStyle = theme.textPrimary;
        ctx.font = `600 ${theme.isMobile ? 10 : 11}px Inter, system-ui, sans-serif`;
        ctx.textBaseline = "middle";
        meta.data.forEach((bar, idx) => {
          const val = items[idx]?.meanScore ?? 0;
          if (val > 0) ctx.fillText(val.toFixed(1), bar.x + 5, bar.y);
        });
        ctx.restore();
      },
    };

    this.mountOrReplace({
      type: "bar",
      data: {
        labels: items.map((i) => i.label),
        datasets: [
          {
            label: "Rata-rata Nilai Akhir",
            data: items.map((i) => Number(i.meanScore.toFixed(2))),
            backgroundColor: theme.chart2,
            borderRadius: 6,
            maxBarThickness: theme.isMobile ? 24 : 28,
          },
        ],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 240 },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: theme.tooltipBg,
            callbacks: {
              label: (ctx) => {
                const row = items[ctx.dataIndex];
                return [
                  ` Rata-rata Nilai: ${row.meanScore.toFixed(2)}`,
                  ` Populasi: ${row.count.toLocaleString("id-ID")} siswa (${row.percentage.toFixed(1)}%)`,
                ];
              },
            },
          },
        },
        scales: {
          x: {
            min: 0,
            max: 114,
            ticks: { color: theme.textMuted, font: { size: theme.isMobile ? 10 : 11 } },
            grid: { color: theme.gridColor },
          },
          y: {
            ticks: { color: theme.textPrimary, font: { size: theme.isMobile ? 10.5 : 11.5, weight: 500 } },
            grid: { display: false },
          },
        },
      },
      plugins: [horizLabelPlugin],
    });
  }
}

export class StudyGroupTrendChart extends BaseChartWidget {
  public override render(slice: SlicedAnalyticsResult, theme: ChartThemeTokens): void {
    const items = slice.studyHoursBreakdown;
    const compactLabels = items.map((i) =>
      theme.isMobile ? i.label.replace(" Jam", "j") : i.label
    );

    const valueLabelPlugin: Plugin<"bar"> = {
      id: "studyGroupLabels",
      afterDatasetsDraw: (chart) => {
        const { ctx } = chart;
        const meta = chart.getDatasetMeta(0);
        ctx.save();
        ctx.fillStyle = theme.textPrimary;
        ctx.font = `600 ${theme.isMobile ? 10 : 11}px Inter, system-ui, sans-serif`;
        ctx.textAlign = "center";
        meta.data.forEach((bar, idx) => {
          const val = items[idx]?.meanScore ?? 0;
          if (val > 0) ctx.fillText(val.toFixed(1), bar.x, bar.y - 6);
        });
        ctx.restore();
      },
    };

    this.mountOrReplace({
      type: "bar",
      data: {
        labels: compactLabels,
        datasets: [
          {
            label: "Rata-rata Nilai Akhir",
            data: items.map((i) => Number(i.meanScore.toFixed(2))),
            backgroundColor: [
              theme.primaryMuted,
              theme.primarySoft,
              theme.chart3,
              theme.chart2,
              theme.primary,
            ],
            borderRadius: 6,
            maxBarThickness: theme.isMobile ? 34 : 46,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 240 },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: theme.tooltipBg,
            callbacks: {
              label: (ctx) => {
                const row = items[ctx.dataIndex];
                return [
                  ` Rata-rata Nilai: ${row.meanScore.toFixed(2)}`,
                  ` Populasi: ${row.count.toLocaleString("id-ID")} siswa (${row.percentage.toFixed(1)}%)`,
                ];
              },
            },
          },
        },
        scales: {
          x: {
            ticks: { color: theme.textPrimary, font: { size: theme.isMobile ? 10 : 11.5, weight: 500 } },
            grid: { display: false },
          },
          y: {
            min: 0,
            max: 110,
            ticks: { color: theme.textMuted, font: { size: theme.isMobile ? 10 : 11 } },
            grid: { color: theme.gridColor },
          },
        },
      },
      plugins: [valueLabelPlugin],
    });
  }
}

export class DashboardChartOrchestrator {
  private readonly bentoWidgets: readonly BaseChartWidget[];
  private readonly studioWidgets: readonly BaseChartWidget[];

  constructor(catalog: DimensionCatalog) {
    this.bentoWidgets = [
      new BentoGoalDonutChart("bento-donut-canvas"),
      new StudyScatterRegressionChart("bento-scatter-canvas"),
      new ScoreHistogramChart("bento-histogram-canvas"),
    ];
    this.studioWidgets = [
      new ScoreHistogramChart("chart-histogram"),
      new GradeDonutChart("chart-donut", catalog),
      new ParticipationBarChart("chart-participation"),
      new StudyScatterRegressionChart("chart-scatter"),
      new AttendanceHorizontalChart("chart-attendance"),
      new StudyGroupTrendChart("chart-study-groups"),
    ];
  }

  public renderBentoCharts(slice: SlicedAnalyticsResult, isDark: boolean): void {
    const theme = ChartThemeFactory.create(isDark);
    for (const w of this.bentoWidgets) {
      w.render(slice, theme);
    }
  }

  public renderStudioCharts(slice: SlicedAnalyticsResult, isDark: boolean): void {
    const theme = ChartThemeFactory.create(isDark);
    for (const w of this.studioWidgets) {
      w.render(slice, theme);
    }
  }
}
