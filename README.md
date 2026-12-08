# Doctor Tracker API

Standalone Express REST API for Doctor Tracker. It validates Better Auth sessions, applies Patient/Doctor/Admin authorization, manages doctor and patient records, and stores appointment and care-team data in MongoDB.

## Setup

1. Install Node.js 20.9 or newer and MongoDB (local or hosted).
2. Run `npm install`.
3. Copy `.env.example` to `.env`.
4. Set `MONGODB_URL`, `BETTER_AUTH_URL`, `BETTER_AUTH_SECRET`, `FRONTEND_URL`, `ADMIN_EMAILS`, and `PORT`. The frontend and backend must share the MongoDB database, Better Auth URL, secret, and admin email list.
5. Start the service with `npm start`. The default API address is [http://localhost:5000](http://localhost:5000).

For production, set `FRONTEND_URL` and `BETTER_AUTH_URL` to the public frontend origin. Configure `BACKEND_API_URL` in the frontend hosting environment with this API's public origin. The Next.js same-origin route forwards session cookies to this service, so the frontend and API can use separate Vercel hosts.

## API overview

- `/api/admin/*` — protected user, doctor, patient, appointment, and analytics operations.
- `/api/doctor/*` — doctor-owned appointment publishing, editing, and booking review.
- `/api/patient/*` — approved appointment discovery, booking, booking history, and patient dashboard data.

Protected routes read the Better Auth session cookie through `fromNodeHeaders` and reject requests without the required role. Responses are JSON; list endpoints support server-side search/filtering and pagination. MongoDB indexes cover role/date lists, appointment schedules, and doctor-patient assignments.

See the [frontend README](https://github.com/mdmahadih673/doctor-tracker-client#readme) for the complete system architecture, shared setup, and design decisions.