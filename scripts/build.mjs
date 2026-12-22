import { copyFile, mkdir } from "node:fs/promises";
import { build } from "esbuild";

await mkdir("dist/web", { recursive: true });
await Promise.all([
  ...["admin", "export-allowlist", "student", "inbound", "concierge-admit", "concierge", "email-pull", "cleanup", "push-worker", "ses-feedback", "realtime-auth"].map((entry) => build({
    entryPoints: [`src/${entry}.ts`], outfile: `dist/${entry}/index.js`,
    platform: "node", target: "node22", format: "cjs", bundle: true, logLevel: "warning",
  })),
  build({
    entryPoints: ["web/app.ts"], outfile: "dist/web/app.js",
    platform: "browser", target: "es2022", format: "esm", bundle: true, logLevel: "warning",
  }),
  copyFile("web/index.html", "dist/web/index.html"),
  copyFile("web/captcha.html", "dist/web/captcha.html"),
  copyFile("web/logo.svg", "dist/web/logo.svg"),
  copyFile("web/style.css", "dist/web/style.css"),
  copyFile("web/push-worker.js", "dist/web/push-worker.js"),
  copyFile("web/manifest.webmanifest", "dist/web/manifest.webmanifest"),
]);
