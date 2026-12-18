# GOLDEN ERA — site + admin panel

## Run it
1. Install Node.js 18+ (https://nodejs.org)
2. In this folder: `npm install` then `npm start`
3. Site: http://localhost:3000  ·  Admin: http://localhost:3000/admin

## Admin
- Sign in with the password you chose. Change it any time: `npm run set-password -- "new password"`, then restart.
- Only a salted scrypt hash is stored (in `.env`). **Keep `.env` private — never upload or commit it.**
- Upload photos/videos (unpublished by default), edit title/description/category, set video thumbnails, publish/unpublish, delete. Published items appear automatically in the Gallery and Videos pages.
- Files live in `data/uploads`, records in `data/db.json`. **Back up the `data` folder.**

## Putting it online
Use a host with a persistent disk or a VPS (Render, Railway, Fly.io, DigitalOcean…). Set `NODE_ENV=production` (adds the Secure cookie flag; needs HTTPS), `ADMIN_PASSWORD_HASH`, `SESSION_SECRET`, and point `DATA_DIR` at the persistent disk.
Serverless hosts (Vercel/Netlify) wipe local files, so uploads would not persist there.

## Security notes
Server-side login, HttpOnly SameSite=Strict session cookie (12 h), login rate limit (5 tries / 15 min), protected admin API, extension + MIME checks, 15 MB image / 300 MB video limits, unpublished files are not publicly reachable.
