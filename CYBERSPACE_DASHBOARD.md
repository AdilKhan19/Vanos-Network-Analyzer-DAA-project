# Cyberspace Dashboard (new page, route `/cyberspace`)

Sidebar: **Cyberspace Dashboard** (after Overview).

New files
- `src/pages/CyberDashboard.tsx`        page (graph, Dinic controls, KPIs, 4 donuts)
- `src/pages/cyberspace.css`            scoped styles (all classes prefixed `cy-`, one font: Electrolize, fixed type scale `--fs-*`)
- `src/components/ui/GlassDonut.tsx`    ultra-thin glass donut with live centre telemetry
- `src/components/ui/GlassPanel.tsx`    glass card with optional 3D tilt
- `src/components/three/CyberScene.tsx` Three.js backdrop (wireframe core, particles toward camera, shockwave on isolate)
- `src/hooks/useTween.ts`               number/array easing + reduced-motion hook
- `src/lib/isolation.ts`                capacity profiles + helpers on the VANOS network

Changed files
- `src/lib/algorithms.ts`   + `dinic()` (max-flow/min-cut, multi-sink) and `reachableFrom()`
- `scripts/verify-algorithms.ts`  + Dinic checks (vs Edmonds-Karp on the real network x3 profiles and 400 random graphs)
- `src/components/layout/AppShell.tsx`  route + `#cyber-scene-slot` backdrop layer
- `src/lib/nav.ts`, `src/index.css` (Electrolize import), `vite.config.ts` (three chunk), `package.json` (three, @fontsource/electrolize, @types/three)

Run: `npm install && npm run dev` · checks: `npm run typecheck && npm run verify && npm run build`
Camera: drag on empty space to orbit, Shift/Ctrl + wheel (or the +/-/reset buttons) to zoom.
Settings integration: accent colour, reduced motion and toasts follow the existing Settings page.
