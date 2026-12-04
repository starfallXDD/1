# Starfall username/password accounts

This folder contains the Cloudflare Worker API and D1 database schema for Starfall game progress accounts.

## Features
- Username and password registration/login; no email or verification code.
- PBKDF2-SHA-256 password hashes with unique random salts; passwords are not stored in plain text.
- SHA-256 hashes of random session tokens are stored in the database.
- Cloud-saves favorites, recently played games, unique games played, and total play count.
- Browser API requests are restricted to the Starfall GitHub Pages origin.

Usernames must be 3–20 characters using letters, numbers, underscores, or hyphens. Passwords must be 8–128 characters. Sessions last 30 days. There is no password-reset email; forgotten passwords currently cannot be recovered.

## One-time setup
1. Create a free Cloudflare account at https://dash.cloudflare.com/.
2. In Workers & Pages, create a D1 database named starfall-accounts.
3. Copy the database ID. Edit worker/wrangler.toml in this repository and replace REPLACE_WITH_DATABASE_ID with that ID.
4. Install Node.js, download/clone this repository, open a terminal in its root folder, and run:

   ```bash
   npx wrangler login
   npx wrangler d1 execute starfall-accounts --remote --file=worker/schema.sql --config worker/wrangler.toml
   npx wrangler deploy --config worker/wrangler.toml
   ```

5. Cloudflare prints a Worker URL ending in .workers.dev. Put that exact URL in pages/account-config.js, replacing the placeholder URL.
6. Commit and push the changed worker/wrangler.toml and pages/account-config.js files to GitHub. GitHub Pages will publish the account interface.
7. Open the games page, create an account, then test logging out and back in.

## Security notes
- Use a unique password; do not reuse a school, email, or other important password.
- Anyone with access to your Cloudflare account can manage the database.
- If the site hostname changes, update ALLOWED_ORIGIN in worker/src/index.js.
- The browser stores the session token in local storage so login survives reloads. Log out on shared devices.
- Cloudflare has free usage limits; check your account's current plan and usage before deploying.
