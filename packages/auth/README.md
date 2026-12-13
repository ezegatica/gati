# `@gati/auth`

Librería oficial de autenticación para el ecosistema **Gati SSO** (`auth-2` + `auth-ui`), basada en **OAuth 2.0 Pragmático (Authorization Code + PKCE S256 + RS256 JWKS + Refresh Token Rotation)**.

Diseñada 100% sobre estándares Web (`fetch`, `crypto.subtle`, `jose`) sin dependencias exclusivas de Node.js, para correr en **Next.js (Edge & Node)**, **React / Vite (SPA)**, **Cloudflare Workers** y **TypeScript puro**.

## Subpaths incluidos

| Import | Entorno | Qué exporta |
| :--- | :--- | :--- |
| `@gati/auth` | Universal (TS, Browser, Node, Workers) | `GatiAuthClient`, `GatiAdminClient`, helpers PKCE (`S256`), `computeGravatarUrl`, tipos |
| `@gati/auth/react` | React 18 / 19 (Vite, SPA) | `<GatiAuthProvider>`, `useAuth()`, `useUser()`, `<RequireAuth>` |
| `@gati/auth/nextjs` | Next.js 13.5–15+ (App Router & Edge Middleware) | `createGatiAuthHandlers`, `createGatiMiddleware`, `getSession`, `requireAuth`, `requireAdmin` |

## Instalación

```bash
# Desde npm (cuando publiques @gati/auth)
npm install @gati/auth

# O en desarrollo local entre repos de workspace
npm install file:../gati
```

## Guías rápidas por plataforma

- [Checklist para integrar una nueva app](./docs/onboarding-new-app.md)
- [Integración en Next.js App Router](./docs/nextjs.md)
- [Integración en React + Vite SPA](./docs/react.md)
- [Integración en TypeScript puro y Cloudflare Workers](./docs/workers-and-ts.md)

## Publicación gratuita en npm (`@gati`)

El scope `@gati` en `npmjs.com` pertenece a tu cuenta (`gati <git@ezegatica.com>`), por lo que publicar paquetes públicos es **100% gratis** y Vercel/Cloudflare los instalan sin configuración adicional de `.npmrc`:

```bash
npm run build
npm test
npm publish --access public
```
