# Guía React + Vite SPA (`@gati/auth/react`)

## 1. Envolver la app con `<GatiAuthProvider>`

```tsx
import { GatiAuthProvider, RequireAuth, useAuth } from '@gati/auth/react';

export function App() {
  return (
    <GatiAuthProvider
      issuerUrl="https://sso.eze.net.ar"
      appId="mi-spa"
    >
      <Main />
    </GatiAuthProvider>
  );
}

function Main() {
  const { user, isAuthenticated, login, logout, getAccountUrl } = useAuth();

  if (!isAuthenticated) {
    return <button onClick={() => login()}>Iniciar sesión con Gati Auth</button>;
  }

  return (
    <div>
      <p>Hola, {user?.displayName || user?.email}</p>
      <a href={getAccountUrl()}>Mi cuenta</a>
      <button onClick={() => logout()}>Salir</button>
    </div>
  );
}
```

`<GatiAuthProvider>` maneja automáticamente el callback `?code=...&state=...` con PKCE `S256`, limpia la URL con `history.replaceState` y renueva el `access_token` antes de que expire.
