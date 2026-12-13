# `@gati` Monorepo

Monorepo oficial de librerías compartidas bajo el namespace `@gati` (`npm workspaces`).

## Paquetes

| Paquete | Ruta | Descripción |
| :--- | :--- | :--- |
| [`@gati/auth`](./packages/auth/README.md) | `packages/auth` | Cliente SSO OAuth2/PKCE, hooks React (`@gati/auth/react`) y helpers Next.js (`@gati/auth/nextjs`) |

## Comandos del Monorepo

```bash
npm install          # Instala dependencias de todos los workspaces
npm run typecheck    # Verifica tipos en todos los paquetes
npm run build        # Compila ESM + CJS + .d.ts de todos los paquetes
npm test             # Ejecuta tests de todos los paquetes
npm run publish:auth # Publica @gati/auth en npmjs.com (gratis con --access public)
```

## Cómo agregar un nuevo paquete `@gati/<nombre>`

1. Crear carpeta `packages/<nombre>/` con su `package.json` (`"name": "@gati/<nombre>"`, `"publishConfig": { "access": "public" }`).
2. Extender `../../tsconfig.base.json` en `packages/<nombre>/tsconfig.json`.
3. Ejecutar `npm install` en la raíz para enlazar el nuevo workspace.
