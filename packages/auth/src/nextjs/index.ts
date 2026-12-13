import { NextRequest, NextResponse } from 'next/server';
import { cookies, headers } from 'next/headers';
import { redirect } from 'next/navigation';
import { GatiAuthClient } from '../client';
import type { GatiClientConfig, GatiSession, GatiUser } from '../types';

export interface GatiNextConfig extends GatiClientConfig {
	/** Base path of the Next.js auth route handlers (default: /api/auth) */
	authBasePath?: string;
	/** Default destination after successful login (default: /dashboard) */
	defaultRedirect?: string;
	/** Login page path in the Next.js app (default: /login) */
	loginPath?: string;
	/** Restrict access exclusively to users with role === 'admin' */
	requireAdmin?: boolean;
	/** Verify live token revocation against the SSO backend in middleware (default: Boolean(requireAdmin)) */
	checkRevocation?: boolean;
	/** Cookie name prefix (default: gati) */
	cookiePrefix?: string;
}

export interface GatiMiddlewareConfig extends GatiNextConfig {
	/** Route prefixes requiring an authenticated session (default: ['/dashboard']) */
	protectedPaths?: string[];
	/** API prefixes returning 401/403 JSON instead of redirecting (default: ['/api']) */
	apiPaths?: string[];
	/** Paths allowed without authentication even inside protected prefixes */
	publicPaths?: string[];
}

const REFRESH_COOKIE_MAX_AGE = 90 * 24 * 3600;
const ACCESS_COOKIE_MAX_AGE = 15 * 60;

function getCookieNames(prefix = 'gati') {
	return {
		access: `${prefix}_access`,
		refresh: `${prefix}_refresh`,
		pkce: `${prefix}_pkce`,
	};
}

function isSafeRelativePath(path: string | null): path is string {
	return Boolean(path && path.startsWith('/') && !path.startsWith('//'));
}

function getRequestOrigin(request: NextRequest): string {
	const proto = request.headers.get('x-forwarded-proto') || request.nextUrl.protocol.replace(':', '');
	const host = request.headers.get('x-forwarded-host') || request.headers.get('host') || request.nextUrl.host;
	return `${proto}://${host}`;
}

function cookieOptions(isHttps: boolean, maxAge: number) {
	return {
		httpOnly: true,
		sameSite: 'lax' as const,
		path: '/',
		secure: isHttps,
		maxAge,
	};
}

function clearAuthCookies(
	res: NextResponse,
	names: { access: string; refresh: string; pkce: string },
	isHttps: boolean
) {
	const expired = {
		...cookieOptions(isHttps, 0),
		expires: new Date(0),
	};
	res.cookies.set(names.access, '', expired);
	res.cookies.set(names.refresh, '', expired);
	res.cookies.set(names.pkce, '', expired);
}

export function createGatiAuthHandlers(config: GatiNextConfig) {
	const client = new GatiAuthClient(config);
	const basePath = (config.authBasePath || '/api/auth').replace(/\/$/, '');
	const defaultRedirect = config.defaultRedirect || '/dashboard';
	const loginPath = config.loginPath || '/login';
	const names = getCookieNames(config.cookiePrefix);

	async function handleGet(request: NextRequest) {
		const url = new URL(request.url);
		const action = url.pathname.replace(basePath, '').replace(/^\/+/, '');
		const origin = getRequestOrigin(request);
		const isHttps = origin.startsWith('https://');
		const callbackUrl = `${origin}${basePath}/callback`;

		if (action === 'login') {
			const nextParam = url.searchParams.get('next');
			const next = isSafeRelativePath(nextParam) ? nextParam : defaultRedirect;
			const forceLogin =
				url.searchParams.get('force') === '1' || url.searchParams.get('prompt') === 'login';

			if (!forceLogin) {
				const accessToken = request.cookies.get(names.access)?.value;
				if (accessToken) {
					const verified = await client.verifyAccessToken(accessToken, {
						requireAdmin: config.requireAdmin,
					});
					if (verified.valid && verified.user) {
						return NextResponse.redirect(new URL(next, origin), 302);
					}
				}

				const refreshToken = request.cookies.get(names.refresh)?.value;
				if (refreshToken) {
					try {
						const tokens = await client.refreshToken(refreshToken);
						if (!config.requireAdmin || tokens.user.role === 'admin') {
							const res = NextResponse.redirect(new URL(next, origin), 302);
							res.cookies.set(
								names.access,
								tokens.access_token,
								cookieOptions(isHttps, tokens.expires_in || ACCESS_COOKIE_MAX_AGE)
							);
							res.cookies.set(
								names.refresh,
								tokens.refresh_token,
								cookieOptions(isHttps, REFRESH_COOKIE_MAX_AGE)
							);
							return res;
						}
					} catch {
						// Refresh failed, proceed with SSO login
					}
				}
			}

			const { url: authUrl, state, codeVerifier } = await client.createAuthorizationRequest(callbackUrl);

			const res = NextResponse.redirect(authUrl, 302);
			res.cookies.set(
				names.pkce,
				JSON.stringify({ state, codeVerifier, next }),
				cookieOptions(isHttps, 300)
			);
			return res;
		}

		if (action === 'callback') {
			const code = url.searchParams.get('code');
			const state = url.searchParams.get('state');
			const rawPkce = request.cookies.get(names.pkce)?.value;

			if (!code) {
				return NextResponse.redirect(new URL(`${loginPath}?error=missing_code`, origin), 302);
			}

			let codeVerifier: string | undefined;
			let next = defaultRedirect;

			if (!rawPkce) {
				return NextResponse.redirect(new URL(`${loginPath}?error=invalid_state`, origin), 302);
			}

			try {
				const parsed = JSON.parse(rawPkce) as {
					state?: string;
					codeVerifier?: string;
					next?: string;
				};
				if (!parsed.state || !state || parsed.state !== state) {
					return NextResponse.redirect(new URL(`${loginPath}?error=invalid_state`, origin), 302);
				}
				codeVerifier = parsed.codeVerifier;
				if (isSafeRelativePath(parsed.next || null)) next = parsed.next!;
			} catch {
				return NextResponse.redirect(new URL(`${loginPath}?error=invalid_state`, origin), 302);
			}

			try {
				const tokens = await client.exchangeCode({
					code,
					codeVerifier,
					redirectUri: callbackUrl,
				});

				if (config.requireAdmin && tokens.user.role !== 'admin') {
					const denied = NextResponse.redirect(
						new URL(`${loginPath}?error=admin_required`, origin),
						302
					);
					denied.cookies.delete(names.pkce);
					return denied;
				}

				const previousRefresh = request.cookies.get(names.refresh)?.value;
				if (previousRefresh && previousRefresh !== tokens.refresh_token) {
					void client.logout({ refreshToken: previousRefresh }).catch(() => undefined);
				}

				const res = NextResponse.redirect(new URL(next, origin), 302);
				res.cookies.delete(names.pkce);
				res.cookies.set(
					names.access,
					tokens.access_token,
					cookieOptions(isHttps, tokens.expires_in || ACCESS_COOKIE_MAX_AGE)
				);
				res.cookies.set(
					names.refresh,
					tokens.refresh_token,
					cookieOptions(isHttps, REFRESH_COOKIE_MAX_AGE)
				);
				return res;
			} catch (err) {
				const msg = err instanceof Error ? err.message : 'callback_failed';
				const failed = NextResponse.redirect(
					new URL(`${loginPath}?error=${encodeURIComponent(msg)}`, origin),
					302
				);
				failed.cookies.delete(names.pkce);
				return failed;
			}
		}

		if (action === 'logout') {
			const accessToken = request.cookies.get(names.access)?.value;
			const refreshToken = request.cookies.get(names.refresh)?.value;
			await client.logout({ accessToken, refreshToken });
			const res = NextResponse.redirect(new URL(loginPath, origin), 302);
			clearAuthCookies(res, names, isHttps);
			return res;
		}

		if (action === 'session') {
			const accessToken = request.cookies.get(names.access)?.value;
			const refreshToken = request.cookies.get(names.refresh)?.value;

			if (accessToken) {
				const verified = await client.verifyAccessToken(accessToken, {
					requireAdmin: config.requireAdmin,
				});
				if (verified.valid && verified.user) {
					return NextResponse.json({ authenticated: true, user: verified.user });
				}
			}

			if (refreshToken) {
				try {
					const tokens = await client.refreshToken(refreshToken);
					if (config.requireAdmin && tokens.user.role !== 'admin') {
						return NextResponse.json({ authenticated: false }, { status: 403 });
					}
					const res = NextResponse.json({ authenticated: true, user: tokens.user });
					res.cookies.set(
						names.access,
						tokens.access_token,
						cookieOptions(isHttps, tokens.expires_in || ACCESS_COOKIE_MAX_AGE)
					);
					res.cookies.set(
						names.refresh,
						tokens.refresh_token,
						cookieOptions(isHttps, REFRESH_COOKIE_MAX_AGE)
					);
					return res;
				} catch {
					// Fall through to unauthenticated
				}
			}

			return NextResponse.json({ authenticated: false }, { status: 401 });
		}

		return NextResponse.json({ error: 'Not Found' }, { status: 404 });
	}

	async function handlePost(request: NextRequest) {
		const url = new URL(request.url);
		const action = url.pathname.replace(basePath, '').replace(/^\/+/, '');
		if (action === 'logout') {
			const isHttps = getRequestOrigin(request).startsWith('https://');
			const accessToken = request.cookies.get(names.access)?.value;
			const refreshToken = request.cookies.get(names.refresh)?.value;
			await client.logout({ accessToken, refreshToken });
			const res = NextResponse.json({ ok: true });
			clearAuthCookies(res, names, isHttps);
			return res;
		}
		return NextResponse.json({ error: 'Method Not Allowed' }, { status: 405 });
	}

	return { GET: handleGet, POST: handlePost };
}

export function createGatiMiddleware(config: GatiMiddlewareConfig) {
	const client = new GatiAuthClient(config);
	const names = getCookieNames(config.cookiePrefix);
	const loginPath = config.loginPath || '/login';
	const defaultRedirect = config.defaultRedirect || '/dashboard';
	const protectedPaths = config.protectedPaths || ['/dashboard'];
	const apiPaths = config.apiPaths || ['/api'];
	const publicPaths = config.publicPaths || ['/api/auth', '/api/public'];

	return async function gatiMiddleware(request: NextRequest) {
		const { pathname, search } = request.nextUrl;
		const isPublic = publicPaths.some((p) => pathname.startsWith(p));
		if (isPublic) {
			return NextResponse.next();
		}

		const isProtectedPage = protectedPaths.some((p) => pathname.startsWith(p));
		const isProtectedApi = apiPaths.some((p) => pathname.startsWith(p));
		const isLoginPage = pathname === loginPath;

		if (!isProtectedPage && !isProtectedApi && !isLoginPage) {
			return NextResponse.next();
		}

		const accessCookie = request.cookies.get(names.access)?.value;
		const refreshCookie = request.cookies.get(names.refresh)?.value;
		const origin = getRequestOrigin(request);
		const isHttps = origin.startsWith('https://');

		let user: GatiUser | undefined;
		let refreshedTokens: { access: string; refresh: string; expiresIn: number } | null = null;

		const shouldCheckRevocation = config.checkRevocation ?? Boolean(config.requireAdmin);
		if (accessCookie) {
			const check = await client.verifyAccessToken(accessCookie, {
				requireAdmin: config.requireAdmin,
			});
			if (check.valid && check.user) {
				if (shouldCheckRevocation && !isLoginPage) {
					const issuer = config.issuerUrl.replace(/\/$/, '');
					const fetcher = config.fetch ?? fetch;
					try {
						const valRes = await fetcher(
							`${issuer}/validate?app=${encodeURIComponent(config.appId)}`,
							{
								method: 'POST',
								headers: { 'Content-Type': 'application/json' },
								body: JSON.stringify({ token: accessCookie }),
								cache: 'no-store',
							}
						);
						if (valRes.ok) {
							const valJson = (await valRes.json().catch(() => null)) as { valid?: boolean } | null;
							if (valJson?.valid) {
								user = check.user;
							}
						}
					} catch {
						// Fail open on transient network errors; keep verified JWT user
						user = check.user;
					}
				} else {
					user = check.user;
				}
			}
		}

		if (!user && refreshCookie) {
			try {
				const tokens = await client.refreshToken(refreshCookie);
				if (!config.requireAdmin || tokens.user.role === 'admin') {
					user = tokens.user;
					refreshedTokens = {
						access: tokens.access_token,
						refresh: tokens.refresh_token,
						expiresIn: tokens.expires_in || ACCESS_COOKIE_MAX_AGE,
					};
				}
			} catch {
				user = undefined;
			}
		}

		if (isLoginPage) {
			if (user) {
				const nextParam = request.nextUrl.searchParams.get('next');
				const target = isSafeRelativePath(nextParam) ? nextParam : defaultRedirect;
				return NextResponse.redirect(new URL(target, request.url));
			}
			return NextResponse.next();
		}

		if (!user) {
			const res = isProtectedApi
				? NextResponse.json(
						{ error: accessCookie || refreshCookie ? 'Forbidden' : 'Unauthorized' },
						{ status: accessCookie || refreshCookie ? 403 : 401 }
					)
				: (() => {
						const loginUrl = new URL(loginPath, request.url);
						loginUrl.searchParams.set('next', `${pathname}${search}`);
						return NextResponse.redirect(loginUrl);
					})();
			if (accessCookie || refreshCookie) {
				clearAuthCookies(res, names, isHttps);
			}
			return res;
		}

		const requestHeaders = new Headers(request.headers);
		if (refreshedTokens) {
			requestHeaders.set('x-gati-access-token', refreshedTokens.access);
		}

		const response = NextResponse.next({
			request: { headers: requestHeaders },
		});

		if (refreshedTokens) {
			response.cookies.set(
				names.access,
				refreshedTokens.access,
				cookieOptions(isHttps, refreshedTokens.expiresIn)
			);
			response.cookies.set(
				names.refresh,
				refreshedTokens.refresh,
				cookieOptions(isHttps, REFRESH_COOKIE_MAX_AGE)
			);
		}

		return response;
	};
}

export async function getAccessToken(config: GatiNextConfig): Promise<string | null> {
	const names = getCookieNames(config.cookiePrefix);
	const headerList = await headers();
	const fromMiddleware = headerList.get('x-gati-access-token');
	if (fromMiddleware) return fromMiddleware;

	const cookieStore = await cookies();
	return cookieStore.get(names.access)?.value ?? null;
}

export async function getSession(config: GatiNextConfig): Promise<GatiSession | null> {
	const client = new GatiAuthClient(config);
	const names = getCookieNames(config.cookiePrefix);
	const cookieStore = await cookies();

	const token = await getAccessToken(config);
	if (token) {
		const res = await client.verifyAccessToken(token, {
			requireAdmin: config.requireAdmin,
		});
		if (res.valid && res.user) {
			return {
				user: res.user,
				accessToken: token,
				expiresAt: typeof res.payload?.exp === 'number' ? res.payload.exp : undefined,
			};
		}
	}

	const refresh = cookieStore.get(names.refresh)?.value;
	if (refresh) {
		try {
			const tokens = await client.refreshToken(refresh);
			if (config.requireAdmin && tokens.user.role !== 'admin') {
				return null;
			}
			return {
				user: tokens.user,
				accessToken: tokens.access_token,
			};
		} catch {
			return null;
		}
	}

	return null;
}

export async function requireAuth(config: GatiNextConfig): Promise<GatiSession> {
	const session = await getSession(config);
	if (!session) {
		redirect(config.loginPath || '/login');
	}
	return session;
}

export async function requireAdmin(config: GatiNextConfig): Promise<GatiSession> {
	const session = await getSession({ ...config, requireAdmin: true });
	if (!session || session.user.role !== 'admin') {
		redirect(config.loginPath || '/login');
	}
	return session;
}
