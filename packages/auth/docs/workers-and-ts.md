# Guía TypeScript puro y Cloudflare Workers (`@gati/auth`)

## 1. Cliente PKCE en TypeScript puro

```ts
import { GatiAuthClient } from '@gati/auth';

const auth = new GatiAuthClient({
  issuerUrl: 'https://sso.eze.net.ar',
  appId: 'app-1',
});

// 1. Generar URL de login con PKCE S256
const { url, state, codeVerifier } = await auth.createAuthorizationRequest(
  'https://mi-app.com/callback'
);

// 2. En el callback, intercambiar el código
const tokens = await auth.exchangeCode({
  code,
  codeVerifier,
  redirectUri: 'https://mi-app.com/callback',
});

// 3. Verificar un Bearer token en cualquier API / Cloudflare Worker
const result = await auth.verifyAccessToken(bearerToken);
if (result.valid) {
  console.log(result.user);
}
```

## 2. Cliente de Administración (`GatiAdminClient`)

```ts
import { GatiAdminClient } from '@gati/auth';

const admin = new GatiAdminClient({ issuerUrl: 'https://sso.eze.net.ar' });
const users = await admin.listUsers(adminAccessToken);
const apps = await admin.listApps(adminAccessToken);
```
