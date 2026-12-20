# MANI HOSTING — Node.js backend starter

## Included
- Email/password registration and login (bcrypt password hashes)
- JWT-protected dashboard API
- HTML and ZIP website uploads (30 MB max)
- Per-user project list and delete endpoint
- Published static sites at `/sites/<slug>/`
- Black Gold responsive frontend

## Run locally
1. Install Node.js 18 or newer.
2. Extract this folder.
3. In the folder run:
   ```bash
   npm install
   ```
4. Set a strong secret (32+ characters):
   - Linux/macOS:
     ```bash
     export JWT_SECRET="replace-with-a-long-random-secret-at-least-32-chars"
     npm start
     ```
   - Windows PowerShell:
     ```powershell
     $env:JWT_SECRET="replace-with-a-long-random-secret-at-least-32-chars"
     npm start
     ```
5. Open `http://localhost:3000`.

## Deploying on a Node.js host
Upload the project folder to a Node.js hosting service, set the start command to `npm start`, and set the environment variable `JWT_SECRET`. Use a persistent disk/volume for `data/` and `sites/`; otherwise uploaded projects and account records may disappear after restart or redeploy.

## Important production requirements
- This is a functional starter, not a finished commercial hosting infrastructure.
- Published URLs currently use `https://your-domain/sites/slug/`. They are not independent real subdomains.
- To offer `slug.yourdomain.com`, configure wildcard DNS (`*.yourdomain.com`) and a reverse proxy/host that routes each hostname to the matching site directory. DNS and proxy setup are provider-specific.
- Add HTTPS, backups, malware scanning, upload quotas, email verification, password reset, admin moderation, audit logging, monitoring and a proper database before accepting public customers.
- The demo does not include payment processing or actual paid plan enforcement.
- Never commit `.env` or your JWT secret. Use the hosting provider's environment-variable settings.
