# `@gati/auth`

Lightweight OAuth 2.0 + PKCE (`S256`) + RS256 JWKS authentication SDK for **Next.js (App Router & Edge Middleware)**, **React**, **Cloudflare Workers**, and **TypeScript**.

Built on standard Web APIs (`fetch`, `crypto.subtle`, `jose`) with zero Node-only runtime dependencies.

## Installation

```bash
npm install @gati/auth
```

## Subpath Exports

| Import | Target | Exports |
| --- | --- | --- |
| `@gati/auth` | Universal (TS, Browser, Node, Workers) | `GatiAuthClient`, `GatiAdminClient`, PKCE helpers, types |
| `@gati/auth/react` | React 18 / 19 (SPA) | `GatiAuthProvider`, `useAuth`, `useUser`, `RequireAuth` |
| `@gati/auth/nextjs` | Next.js App Router & Middleware | `createGatiAuthHandlers`, `createGatiMiddleware`, `getSession`, `requireAuth`, `requireAdmin` |

## Quick Start (Next.js App Router)

```ts
// app/api/auth/[...gati]/route.ts
import { createGatiAuthHandlers } from '@gati/auth/nextjs';
import { gatiAuthConfig } from '@/lib/auth';

export const { GET, POST } = createGatiAuthHandlers(gatiAuthConfig);
```

## Documentation

- [Onboarding a New App](./docs/onboarding-new-app.md)
- [Next.js App Router Guide](./docs/nextjs.md)
- [React + Vite SPA Guide](./docs/react.md)
- [TypeScript & Cloudflare Workers Guide](./docs/workers-and-ts.md)

## License

MIT
