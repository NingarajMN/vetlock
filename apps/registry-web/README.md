# VetLock Public Trust Registry Web UI

A zero-dependency, static, dark-mode web dashboard for browsing VetLock Observatory behavioral trust scores (`A`–`F` and unrated `U`), confidence/freshness telemetry, static heuristic findings, and tool-definition drift timelines.

## 1. Export Registry Data

Generate `index.json` and `targets/<hash>.json` from your VetLock Observatory SQLite database into this directory:

```bash
vetlock observatory export --out-dir apps/registry-web
```

## 2. Serve Locally

Serve the directory over HTTP (browsers block `fetch()` against `file://` URLs):

```bash
cd apps/registry-web
python -m http.server 8080
```

Then open <http://localhost:8080> in your browser.

To point at an alternate same-origin relative feed file, pass `?data=path/to/index.json` (schemes, `//`, and `..` traversal are rejected).

## 3. Deploy as a Static Site

Because the app is pure HTML, CSS, and vanilla JavaScript with no build step, you can deploy `apps/registry-web` directly after running `vetlock observatory export --out-dir apps/registry-web`:

- **Vercel**: Set the project **Root Directory** to `apps/registry-web` and leave the build command empty (or run `vetlock observatory export --out-dir apps/registry-web` in CI before deploying).
- **Cloudflare Pages**: Connect the repository, set **Build output directory** to `apps/registry-web`, and leave the build command empty (or publish via `wrangler pages deploy apps/registry-web`).
- **GitHub Pages**: Upload `apps/registry-web` as the Pages artifact in GitHub Actions (for example, after a scheduled `vetlock observatory poll` + `vetlock observatory export --out-dir apps/registry-web` workflow).
