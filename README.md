# Job Order Hub

Mobile-friendly Job Order Monitoring & Dispatch Hub built with Node.js, Express, PostgreSQL, Tailwind CSS, and Chart.js.

## Included Files
- `server.js` — Express backend with PostgreSQL auto-table initialization (`job_orders`, `shared_links`, `jo_audit_logs`), server-enforced coworker link permissions/revocation, and audit logging.
- `public/index.html` — Dispatch Command Center UI with KPI cards, Grocery Dispatch Watchlist, Rider & Backup Rider drop charts, quick filter chips, duplicate JO warning, CSV export, shift summary copy, encoding forms, audit trail, and Coworker Access manager.
- `package.json` — Node dependencies (`express`, `pg`, `dotenv`).
- `.env.example` — Environment variable template.

## Quick Setup
1. Install dependencies:
   ```bash
   npm install
   ```
2. Set `DATABASE_URL` in `.env` (or in your hosting provider's Environment settings).
3. Start the server:
   ```bash
   npm start
   ```
