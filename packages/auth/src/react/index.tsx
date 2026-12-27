import React, {
	createContext,
	useCallback,
	useContext,
	useEffect,
	useMemo,
	useRef,
	useState,
	type ReactNode,
} from 'react';
import { GatiAuthClient } from '../client';
import type { GatiClientConfig, GatiUser } from '../types';

interface StoredSession {
	accessToken: string;
	refreshToken: string;
	expiresAt: number;
	user: GatiUser;
}

export interface GatiAuthContextValue {
	user: GatiUser | null;
	accessToken: string | null;
	isAuthenticated: boolean;
	isLoading: boolean;
	error: string | null;
	login: (redirectUri?: string) => Promise<void>;
	logout: () => Promise<void>;
	refresh: () => Promise<string | null>;
	getAccountUrl: (returnTo?: string) => string;
}

const GatiAuthContext = createContext<GatiAuthContextValue | null>(null);

export interface GatiAuthProviderProps extends GatiClientConfig {
	children: ReactNode;
	redirectUri?: string;
	storage?: 'localStorage' | 'sessionStorage';
	autoRefresh?: boolean;
}

function timingSafeEqual(a: string, b: string): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) {
		diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
	}
	return diff === 0;
}

export function GatiAuthProvider({
	children,
	issuerUrl,
	loginUiUrl,
	appId,
	redirectUri,
	storage = 'localStorage',
	autoRefresh = true,
	fetch: customFetch,
}: GatiAuthProviderProps) {
	const client = useMemo(
		() => new GatiAuthClient({ issuerUrl, loginUiUrl, appId, fetch: customFetch }),
		[issuerUrl, loginUiUrl, appId, customFetch]
	);

	const storageKey = `gati_auth_session:${appId}`;
	const pkceKey = `gati_auth_pkce:${appId}`;

	const [session, setSession] = useState<StoredSession | null>(null);
	const [isLoading, setIsLoading] = useState(true);
	const [error, setError] = useState<string | null>(null);
	const refreshTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

	const getStore = useCallback((): Storage | null => {
		if (typeof window === 'undefined') return null;
		return storage === 'sessionStorage' ? window.sessionStorage : window.localStorage;
	}, [storage]);

	const persistSession = useCallback(
		(next: StoredSession | null) => {
			setSession(next);
			const store = getStore();
			if (!store) return;
			if (next) store.setItem(storageKey, JSON.stringify(next));
			else store.removeItem(storageKey);
		},
		[getStore, storageKey]
	);

	const refresh = useCallback(async (): Promise<string | null> => {
		const store = getStore();
		const raw = store?.getItem(storageKey);
		const current: StoredSession | null = session || (raw ? JSON.parse(raw) : null);
		if (!current?.refreshToken) return null;

		try {
			const res = await client.refreshToken(current.refreshToken);
			const next: StoredSession = {
				accessToken: res.access_token,
				refreshToken: res.refresh_token,
				expiresAt: Date.now() + res.expires_in * 1000,
				user: res.user,
			};
			persistSession(next);
			return next.accessToken;
		} catch (err) {
			persistSession(null);
			setError(err instanceof Error ? err.message : 'Session expired');
			return null;
		}
	}, [client, getStore, persistSession, session, storageKey]);

	useEffect(() => {
		let cancelled = false;

		async function bootstrap() {
			if (typeof window === 'undefined') return;
			const store = getStore();
			const url = new URL(window.location.href);
			const code = url.searchParams.get('code');
			const state = url.searchParams.get('state');

			if (code) {
				try {
					const rawPkce = window.sessionStorage.getItem(pkceKey);
					window.sessionStorage.removeItem(pkceKey);
					const pkce = rawPkce
						? (JSON.parse(rawPkce) as { state?: string; codeVerifier?: string; redirectUri?: string })
						: null;

					if (!pkce?.state || !state || !timingSafeEqual(pkce.state, state)) {
						throw new Error('OAuth state mismatch');
					}

					const tokens = await client.exchangeCode({
						code,
						codeVerifier: pkce?.codeVerifier,
						redirectUri: pkce?.redirectUri || redirectUri || `${window.location.origin}${window.location.pathname}`,
					});

					url.searchParams.delete('code');
					url.searchParams.delete('state');
					window.history.replaceState({}, '', url.toString());

					if (!cancelled) {
						persistSession({
							accessToken: tokens.access_token,
							refreshToken: tokens.refresh_token,
							expiresAt: Date.now() + tokens.expires_in * 1000,
							user: tokens.user,
						});
						setError(null);
					}
				} catch (err) {
					if (!cancelled) {
						setError(err instanceof Error ? err.message : 'Login failed');
					}
				} finally {
					if (!cancelled) setIsLoading(false);
				}
				return;
			}

			const raw = store?.getItem(storageKey);
			if (raw) {
				try {
					const parsed = JSON.parse(raw) as StoredSession;
					if (parsed.expiresAt > Date.now() + 15_000) {
						if (!cancelled) setSession(parsed);
					} else {
						const tokens = await client.refreshToken(parsed.refreshToken);
						if (!cancelled) {
							persistSession({
								accessToken: tokens.access_token,
								refreshToken: tokens.refresh_token,
								expiresAt: Date.now() + tokens.expires_in * 1000,
								user: tokens.user,
							});
						}
					}
				} catch {
					persistSession(null);
				}
			}

			if (!cancelled) setIsLoading(false);
		}

		void bootstrap();
		return () => {
			cancelled = true;
		};
	}, [client, getStore, persistSession, pkceKey, redirectUri, storageKey]);

	useEffect(() => {
		if (!autoRefresh || !session?.expiresAt) return;
		if (refreshTimerRef.current) clearTimeout(refreshTimerRef.current);

		const delayMs = Math.max(10_000, session.expiresAt - Date.now() - 60_000);
		refreshTimerRef.current = setTimeout(() => {
			void refresh();
		}, delayMs);

		return () => {
			if (refreshTimerRef.current) clearTimeout(refreshTimerRef.current);
		};
	}, [autoRefresh, refresh, session?.expiresAt]);

	const login = useCallback(
		async (overrideRedirectUri?: string) => {
			if (typeof window === 'undefined') return;
			const targetRedirect =
				overrideRedirectUri || redirectUri || `${window.location.origin}${window.location.pathname}`;
			const { url, state, codeVerifier } = await client.createAuthorizationRequest(targetRedirect);
			window.sessionStorage.setItem(
				pkceKey,
				JSON.stringify({ state, codeVerifier, redirectUri: targetRedirect })
			);
			window.location.href = url;
		},
		[client, pkceKey, redirectUri]
	);

	const logout = useCallback(async () => {
		await client.logout({
			accessToken: session?.accessToken,
			refreshToken: session?.refreshToken,
		});
		persistSession(null);
	}, [client, persistSession, session]);

	const getAccountUrl = useCallback(
		(returnTo?: string) => {
			const fallback = typeof window !== 'undefined' ? window.location.href : undefined;
			return client.getAccountUrl(returnTo || fallback);
		},
		[client]
	);

	const value = useMemo<GatiAuthContextValue>(
		() => ({
			user: session?.user ?? null,
			accessToken: session?.accessToken ?? null,
			isAuthenticated: Boolean(session?.user),
			isLoading,
			error,
			login,
			logout,
			refresh,
			getAccountUrl,
		}),
		[error, getAccountUrl, isLoading, login, logout, refresh, session]
	);

	return <GatiAuthContext.Provider value={value}>{children}</GatiAuthContext.Provider>;
}

export function useAuth(): GatiAuthContextValue {
	const ctx = useContext(GatiAuthContext);
	if (!ctx) {
		throw new Error('useAuth must be used within a <GatiAuthProvider>');
	}
	return ctx;
}

export function useUser(): GatiUser | null {
	return useAuth().user;
}

export function RequireAuth({
	children,
	loading = null,
	fallback = null,
	autoRedirect = false,
}: {
	children: ReactNode;
	loading?: ReactNode;
	fallback?: ReactNode;
	autoRedirect?: boolean;
}) {
	const { isAuthenticated, isLoading, login } = useAuth();

	useEffect(() => {
		if (!isLoading && !isAuthenticated && autoRedirect) {
			void login();
		}
	}, [autoRedirect, isAuthenticated, isLoading, login]);

	if (isLoading) return <>{loading}</>;
	if (!isAuthenticated) return <>{fallback}</>;
	return <>{children}</>;
}
