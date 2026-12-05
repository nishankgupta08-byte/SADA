# SADA Web

Next.js App Router frontend using TypeScript, Tailwind CSS v4, shadcn-compatible components, Motion, and Lucide.

## Run locally

```bash
cd web
npm install
npm run dev
```

Open http://localhost:3000.

## Structure

- `app/`: routes, root layout, global styles.
- `components/ui/`: reusable shadcn-style primitives and configured destination for shadcn CLI components.
- `components/`: SADA product views.
- `lib/`: shared utilities.

## Current status

The dashboard uses illustrative preview data. It does not connect to a live API, trigger scans, or represent real security findings. Connect the versioned SADA API before enabling live data or actions.
