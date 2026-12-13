# Onboarding a New App to Gati Auth

Step-by-step checklist for integrating a new application (Next.js, React SPA, or Cloudflare Worker) into Gati SSO (`https://sso.eze.net.ar`).

## 1. Register the App in the Admin Dashboard

Open `https://admin.ezegatica.com/dashboard/apps` and create a new app:

1. **App ID**: lowercase slug (e.g. `my-app`), used as `appId` in `@gati/auth`.
2. **Environments**: add at least `production` (and `preview`, `development`, `local` as needed):
   - `redirectUrl`: e.g. `https://myapp.ezegatica.com/api/auth/callback` (or `http://localhost:3000/api/auth/callback` for `local`).
   - `appUrl`: base URL of that environment.
   - `loginUrl`: direct login route (e.g. `https://myapp.ezegatica.com/api/auth/login`) so the Accounts Center launches directly into the authenticated app.
   - `Restringido`: toggle on specific environments if only certain `userGroups` should access them.
3. **Access Mode**:
   - **Public**: any verified user can sign in.
   - **Beta (Whitelist)**: restrict to selected `userGroups` and/or individual emails.
   - **Solo Admins**: restrict to users with `role === 'admin'`.
4. **Branding**: configure `title`, `logoUrl`, and `backgroundColor`.

## 2. Install `@gati/auth`

```bash
npm install @gati/auth
```

## 3. Configure by Stack

### Next.js (App Router)
1. Create `lib/auth.ts` with `GatiNextConfig`:
   - `issuerUrl`: `'https://sso.eze.net.ar'` (or `http://127.0.0.1:8787` locally)
   - `appId`: `'my-app'`
   - `environment`: `process.env.NEXT_PUBLIC_SSO_ENV || process.env.NEXT_PUBLIC_VERCEL_ENV || 'local'`
   - `requireAdmin`: `true` for admin-only apps
   - `checkRevocation`: `true` (default when `requireAdmin: true`) to enforce immediate logout on F5 when a session is revoked.
2. Add `app/api/auth/[...gati]/route.ts` exporting `createGatiAuthHandlers(gatiAuthConfig)`.
3. Add `middleware.ts` using `createGatiMiddleware`.
4. See [nextjs.md](./nextjs.md) for full code snippets.

### React SPA (Vite)
Wrap your app in `<GatiAuthProvider>` from `@gati/auth/react` and configure `redirectUri`. See [react.md](./react.md).

### Cloudflare Worker (RPC / Service Binding)
1. Add `[[services]]` binding `AUTH` -> `auth-2` and `[vars] SSO_APP_NAME = "my-app"` in `wrangler.toml`.
2. Verify tokens via `await env.AUTH.validateSSO(token, env.SSO_APP_NAME)`. See [workers-and-ts.md](./workers-and-ts.md).

## 4. Smoke Test Checklist

- Sign in via `/api/auth/login` -> redirects through `sso.eze.net.ar` and returns authenticated.
- Open `/account` -> `Apps` tab -> verify the new app opens directly via `loginUrl`.
- Revoke the session in `/account` -> `Sesiones` tab -> refresh the app (F5) and confirm it redirects to `/login`.
