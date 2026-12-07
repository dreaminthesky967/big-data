import path from "node:path";
import { pathToFileURL } from "node:url";
import { defineConfig, loadEnv, type Plugin } from "vite";

/**
 * Plugin OOP untuk menyimulasikan ketiga endpoint Serverless Vercel yang terpisah
 * (`/api/datamart`, `/api/admin-auth`, `/api/admin-logs`) pada mode `npm run dev` & `npm run preview`.
 * Variabel environment dari `.env` hanya dimuat ke proses Node server lokal, tidak pernah diekspos ke bundle klien.
 */
class LocalVercelApiRouterPlugin {
  private static readonly ROUTES: Readonly<Record<string, string>> = {
    "/api/datamart": "api/datamart.js",
    "/api/admin-auth": "api/admin-auth.js",
    "/api/admin-logs": "api/admin-logs.js",
  };

  private static readonly SERVER_ENV_KEYS = [
    "ADMIN_USERNAME",
    "ADMIN_PASSWORD",
    "ADMIN_DISPLAY_NAME",
    "ADMIN_HMAC_SECRET",
  ] as const;

  public static injectLocalServerEnv(mode: string): void {
    const loaded = loadEnv(mode, process.cwd(), "");
    for (const key of LocalVercelApiRouterPlugin.SERVER_ENV_KEYS) {
      if (!process.env[key] && loaded[key]) {
        process.env[key] = loaded[key];
      }
    }
  }

  public static create(): Plugin {
    const mountRoutes = (middlewares: {
      use: (route: string, fn: (req: any, res: any, next: () => void) => void) => void;
    }) => {
      for (const [routePath, relModulePath] of Object.entries(LocalVercelApiRouterPlugin.ROUTES)) {
        const moduleUrl = pathToFileURL(path.resolve(process.cwd(), relModulePath)).href;

        middlewares.use(routePath, async (req, res, next) => {
          const suffix = req.url || "";
          const isExactRoute =
            suffix === "" ||
            suffix === "/" ||
            suffix.startsWith("?") ||
            suffix.startsWith("/?");

          if (!isExactRoute) {
            next();
            return;
          }

          try {
            const normalizedSuffix =
              suffix === "/" ? "" : suffix.startsWith("/?") ? suffix.slice(1) : suffix;
            req.url = `${routePath}${normalizedSuffix}`;
            const mod = await import(moduleUrl);
            await mod.default(req, res);
          } catch {
            if (!res.writableEnded) {
              res.statusCode = 500;
              res.setHeader("Content-Type", "application/json; charset=utf-8");
              res.end(JSON.stringify({ error: "Kesalahan internal pada endpoint API lokal." }));
            }
          }
        });
      }
    };

    return {
      name: "local-vercel-separated-apis",
      configureServer(server) {
        mountRoutes(server.middlewares);
      },
      configurePreviewServer(server) {
        mountRoutes(server.middlewares);
      },
    };
  }
}

export default defineConfig(({ mode }) => {
  LocalVercelApiRouterPlugin.injectLocalServerEnv(mode);

  return {
    plugins: [LocalVercelApiRouterPlugin.create()],
    build: {
      target: "es2022",
      outDir: "dist",
      sourcemap: false,
      chunkSizeWarningLimit: 600,
    },
  };
});
