# Dashboard Analitik Performa Akademik Siswa — Kelompok 8 (SK UNSRI 2026)

Implementasi terpadu **Big Data Analytics berbasis Pola ELTE (*Extract, Load, Transform, Expose*)** pada *Student Performance Dataset* ($N = 1.000.000$ siswa), dengan **desain UX, tata letak Bento Grid, Sidebar kolapsibel, dan palet warna `oklch` mengacu pada `admincn` (Shadcn Studio)**, pemisahan **Role Viewer vs Role Admin (RBAC)** dengan **API terisolasi**, serta arsitektur **Clean Code OOP** yang siap di-*deploy* pada **Vercel (Hobby Tier)**.

### Anggota Kelompok 8 — Departemen Sistem Komputer, Fasilkom UNSRI
1. **Ryan Rizki Pratama** (`09011282429041`)
2. **Steven Cia** (`09011282429066`)
3. **Risky Siburian** (`09011282429076`)
4. **Mackenzo Effendi** (`09011282429078`)

**Dosen Pengampu:** Danny Matthew Saputra, S.T., M.Sc.

---

## Arsitektur Pemisahan Endpoint API & Keamanan Berlapis

Sesuai prinsip *Separation of Privilege* & *Fail-Closed Security*, lapisan backend Vercel Serverless dibagi menjadi **3 endpoint terpisah** dan **1 pustaka inti privat** (`_lib` tidak diekspos publik oleh Vercel):

| Endpoint Serverless | Role yang Diizinkan | Tanggung Jawab & Keamanan |
| :--- | :--- | :--- |
| **`GET /api/datamart`** | `Viewer` & `Admin` | Menyajikan OLAP Cube publik (`< 260 KB`) yang bebas `student_id`/PII, dilengkapi `ETag` (`304`), `X-Data-SHA256`, whitelist query ketat, dan *IP Rate Limiter*. |
| **`POST \| GET \| DELETE /api/admin-auth`** | Autentikasi Sesi | Verifikasi kredensial `scrypt` + waktu-konstan (`crypto.timingSafeEqual`), *CSRF Same-Origin Guard*, *Brute-Force Rate Limiter* per-IP & global, revokasi `jti` saat logout, serta token `HMAC-SHA256` eksklusif di dalam **`HttpOnly; SameSite=Strict` Cookie** (tidak pernah diekspos ke JS). |
| **`GET \| POST /api/admin-logs`** | **Khusus `Admin`** | Brankas log audit server, telemetri ancaman, dan pemindaian ulang `SHA-256`. Akses tanpa sesi `Admin` ditolak dengan **`HTTP 401 Unauthorized`** dan dicatat ke log audit. |

---

## Struktur Berkas Berbasis Kelas (*Clean Code OOP*)

```text
project/
├── Analisis_Performa_Akademik_Siswa_Kelompok_8.ipynb  # Notebook Google Colab OOP + Curated Exporter
├── export_datamart.py          # Pipeline CLI Python OOP (6 kelas)
├── curated_zone/               # Hasil olahan persisten (CSV BI Cube, Statistik, Audit Kualitas, Manifest SHA-256)
├── public/data/                # dashboard_datamart.json & data_integrity_manifest.json
├── api/                        # API Serverless Terpisah (Vercel Ready):
│   ├── _lib/securityCore.js    # HttpSecurityHelper, SlidingWindowRateLimiter, VerifiedDatamartStore, ServerAuditVault, HmacAdminAuthService
│   ├── datamart.js             # PublicDatamartController (/api/datamart)
│   ├── admin-auth.js           # AdminAuthenticationController (/api/admin-auth)
│   └── admin-logs.js           # AdminAuditLogsController (/api/admin-logs)
├── src/                        # Aplikasi Frontend OOP Clean Code (Gaya Desain & Warna `admincn`):
│   ├── types.ts                # Kontrak DTO Analitik & RBAC Role Admin
│   ├── core/
│   │   ├── SecuritySuite.ts    # SecurityAuditLog, InputSanitizer, ClientRateLimiter, WebCryptoIntegrityVerifier, DeepFreezeGuard, AdminSessionManager, AdminLogsApiClient
│   │   └── AnalyticsEngine.ts  # DatamartRepository, FilterStateStore, OlapCubeEngine, SafeCsvExportService
│   ├── ui/
│   │   ├── Icons.ts            # LucideIconFactory (Ikon SVG 100% CSP-safe)
│   │   ├── ChartSuite.ts       # ChartThemeFactory, BaseChartWidget + Subclass Grafik + DashboardChartOrchestrator
│   │   ├── AdminViews.ts       # AdminDom, AdminLoginModalController, AdminLogsWorkspaceView, AdminSecurityIsolationView
│   │   └── DashboardViews.ts   # SafeDom, MobileResponsiveCoordinator, OlapSegmentDatatableController, ExecutiveBentoView, DeepStatisticsView, DashboardController
│   ├── styles.css              # Sistem desain oklch Light & `.dark` + adaptasi Mobile Native
│   └── main.ts                 # Bootstrapper aplikasi
├── index.html                  # App Shell (Collapsible Sidebar + Sticky Header + Bento Main + Login Dialog)
├── vercel.json                 # Routing Serverless + Strict HTTP Security Headers (CSP, HSTS, X-Frame-Options, dll.)
├── .env                        # Variabel rahasia lokal (dilindungi .gitignore & .vercelignore)
└── .env.example                # Template variabel lingkungan untuk Vercel Project Settings
```

---

## Cara Menjalankan & Deploy ke Vercel

### 1. Konfigurasi Environment Variables (`.env`)
Sistem bersifat **Fail-Closed** (tidak menggunakan kredensial default di dalam kode sumber). Pastikan variabel berikut terisi pada `.env` (lokal) dan **Vercel Project Settings → Environment Variables** (produksi):

* `ADMIN_USERNAME` — Username administrator (3–64 karakter)
* `ADMIN_PASSWORD` — Password kuat (minimal 8 karakter, disarankan ≥ 16 karakter acak)
* `ADMIN_DISPLAY_NAME` — Nama tampilan admin di dashboard (opsional)
* `ADMIN_HMAC_SECRET` — Kunci acak kriptografis untuk penandatanganan sesi (minimal 32 karakter)

> File `.env` sudah masuk `.gitignore` dan `.vercelignore` agar tidak pernah terunggah ke repositori Git atau folder publik.

### 2. Menjalankan Secara Lokal
```bash
npm install
npm run dev      # Menjalankan Vite beserta simulasi lokal /api/datamart, /api/admin-auth, /api/admin-logs
npm run build    # Pemeriksaan tipe ketat TypeScript + bundel produksi ke dist/
npm run preview  # Menjalankan pratinjau hasil build produksi secara lokal
```

### 3. Deploy ke Vercel
1. Hubungkan repositori ke **Vercel** (`vercel.com/new`) atau jalankan `npx vercel --prod`.
2. Buka **Project Settings → Environment Variables** di Vercel, lalu masukkan `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `ADMIN_DISPLAY_NAME`, dan `ADMIN_HMAC_SECRET` untuk lingkungan *Production* (dan *Preview* bila perlu).
3. Klik **Deploy** / **Redeploy** agar seluruh endpoint Serverless aktif dengan konfigurasi keamanan penuh.
