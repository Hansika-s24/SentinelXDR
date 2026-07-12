# Frontend

React + TypeScript + Vite dashboard for SentinelXDR, built with **Mantine**.

## Views

- **Dashboard** — stat tiles, incidents-by-severity chart (Recharts), interactive
  **MITRE ATT&CK coverage matrix**, top assets, and a recent-incidents table with
  a **live WebSocket feed** badge.
- **Incidents** — sortable table, links into detail.
- **Incident detail** — AI analyst summary (with llm/templated + confidence
  badge), ordered **timeline**, signals with ATT&CK badges, observables.
- **Assets** — inventory with criticality.
- **Login** — JWT auth against the gateway (demo `admin` / `sentinel`).

## Architecture

- `src/api/` — a typed client (`client.ts`) over the gateway, with shared
  `types.ts` mirroring the backend contracts. Components never call `fetch`.
- `src/auth.tsx` — auth context + route guard.
- `src/useLiveIncidents.ts` — WebSocket hook feeding the live feed.
- `src/components/` — presentational pieces. `AttackMatrix` exposes a pure
  `buildMatrix()` that's unit-tested.
- React Query handles fetching/caching; React Router handles navigation.

## Develop

```bash
cd services/frontend
npm install
npm run dev        # http://localhost:5173, proxies /api -> gateway :8000
npm run test       # Vitest + React Testing Library
npm run build      # type-check + production build
```

## Docker

Multi-stage: Node build → nginx serve. nginx also proxies `/api` (incl. the
WebSocket) to the gateway, so the browser uses a single origin. Exposed on
`:5173` in compose (host) → `:80` in the container.
