# Guía Next.js (`@gati/auth/nextjs`)

## 1. Configuración compartida (`lib/auth.ts`)

```ts
import type { GatiNextConfig } from '@gati/auth/nextjs';

export const gatiAuthConfig: GatiNextConfig = {
  issuerUrl: process.env.NEXT_PUBLIC_SSO_URL || 'https://sso.eze.net.ar',
  loginUiUrl: process.env.NEXT_PUBLIC_SSO_UI_URL || process.env.NEXT_PUBLIC_SSO_URL || 'https://sso.eze.net.ar',
  appId: process.env.NEXT_PUBLIC_SSO_APP_NAME || 'dashboard',
  requireAdmin: true,
  defaultRedirect: '/dashboard',
  loginPath: '/login',
};
```

## 2. Route Handler único (`app/api/auth/[...gati]/route.ts`)

```ts
import { createGatiAuthHandlers } from '@gati/auth/nextjs';
import { gatiAuthConfig } from '@/lib/auth';

export const { GET, POST } = createGatiAuthHandlers(gatiAuthConfig);
```

Expone automáticamente:
- `GET /api/auth/login?next=/dashboard` → Genera PKCE + `state` en cookie `HttpOnly` y redirige a `sso.eze.net.ar`.
- `GET /api/auth/callback?code=...&state=...` → Intercambia el código por `access_token` (15m) + `refresh_token` (90d), setea cookies `HttpOnly; SameSite=Lax` y redirige con `302` a `next`.
- `POST /api/auth/logout` y `GET /api/auth/logout` → Revoca tokens en `auth-2` y limpia cookies.
- `GET /api/auth/session` → Devuelve `{ authenticated, user }`.

## 3. Edge Middleware (`middleware.ts`)

```ts
import { createGatiMiddleware } from '@gati/auth/nextjs';
import { gatiAuthConfig } from './lib/auth';

export default createGatiMiddleware({
  ...gatiAuthConfig,
  protectedPaths: ['/dashboard'],
  apiPaths: ['/api'],
  publicPaths: ['/api/auth', '/api/public'],
});

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
```

El middleware verifica la firma RS256 localmente contra `/.well-known/jwks.json` cacheado en memoria (`<1 ms`) y refresca automáticamente el JWT si expiró pero `gati_refresh` sigue vigente.

## 4. Server Components y Server Actions

```ts
import { requireAdmin, getSession } from '@gati/auth/nextjs';
import { gatiAuthConfig } from '@/lib/auth';

export async function myAdminAction() {
  'use server';
  const session = await requireAdmin(gatiAuthConfig);
  // session.user y session.accessToken listos para llamar a GatiAdminClient
}
```
