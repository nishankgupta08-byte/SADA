# Cloudflare Pages deployment

This frontend is exported as a static Next.js site for Cloudflare Pages.

- Pages project: `sada-security`
- Root directory: `web`
- Build command: `npm run build`
- Build output directory: `out`
- Production branch: `feature/sada-security-dashboard-ui`
- Node.js: 22

The current dashboard is a static UI preview with illustrative data. It does not execute scans or connect to the Rust API. Keep live security actions disabled until the API, authentication, tenant isolation, and scanner safety controls are integrated.


Deployment note: Cloudflare Pages path-based build filters are disabled for this branch so changes to the web app reliably trigger a build.

Build trigger check: wildcard path filter enabled.

Pages watch-path rule set to `*` to include repository changes.
