import { describe, it, expect } from 'vitest';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import {
	computeGravatarUrl,
	GatiAdminClient,
	GatiAuthClient,
	generateCodeChallenge,
	generateCodeVerifier,
} from '../src';

describe('@gati/auth core', () => {
	it('generates PKCE S256 challenge and authorization URL', async () => {
		const client = new GatiAuthClient({
			issuerUrl: 'https://sso.eze.net.ar',
			loginUiUrl: 'http://localhost:5173',
			appId: 'dashboard',
		});

		const verifier = generateCodeVerifier();
		const challenge = await generateCodeChallenge(verifier);
		expect(verifier.length).toBeGreaterThanOrEqual(43);
		expect(challenge.length).toBe(43);

		const authReq = await client.createAuthorizationRequest('http://localhost:3000/api/auth/callback');
		const url = new URL(authReq.url);
		expect(url.origin).toBe('http://localhost:5173');
		expect(url.pathname).toBe('/login');
		expect(url.searchParams.get('app')).toBe('dashboard');
		expect(url.searchParams.get('code_challenge_method')).toBe('S256');
		expect(url.searchParams.get('state')).toBe(authReq.state);
	});

	it('computes SHA-256 Gravatar URL', async () => {
		const url = await computeGravatarUrl('  user@example.com ');
		expect(url).toMatch(/^https:\/\/www\.gravatar\.com\/avatar\/[a-f0-9]{64}\?s=200&d=identicon$/);
	});

	it('verifies RS256 access tokens locally via mocked JWKS and enforces admin role', async () => {
		const { privateKey, publicKey } = await generateKeyPair('RS256');
		const jwk = await exportJWK(publicKey);
		jwk.kid = 'test-kid';
		jwk.alg = 'RS256';
		jwk.use = 'sig';

		const jwt = await new SignJWT({
			sub: 'u1',
			email: 'admin@ezegatica.com',
			role: 'admin',
			name: 'Eze',
			avatarType: 'emoji',
			avatarValue: '🚀',
			emailVerified: true,
		})
			.setProtectedHeader({ alg: 'RS256', kid: 'test-kid' })
			.setIssuedAt()
			.setExpirationTime('15m')
			.sign(privateKey);

		// Intercept global fetch temporarily or pass custom fetch to JWKS?
		// Note: jose's createRemoteJWKSet uses global fetch; mock global fetch for JWKS endpoint
		const origFetch = globalThis.fetch;
		globalThis.fetch = (async () =>
			new Response(JSON.stringify({ keys: [jwk] }), {
				status: 200,
				headers: { 'Content-Type': 'application/json' },
			})) as typeof fetch;

		try {
			const client = new GatiAuthClient({
				issuerUrl: 'https://sso.eze.net.ar',
				appId: 'dashboard',
			});
			const res = await client.verifyAccessToken(jwt, { requireAdmin: true });
			expect(res.valid).toBe(true);
			expect(res.user?.email).toBe('admin@ezegatica.com');
			expect(res.user?.avatarValue).toBe('🚀');
		} finally {
			globalThis.fetch = origFetch;
		}
	});

	it('verifies ES256 (P-256) access tokens locally via mocked JWKS', async () => {
		const { privateKey, publicKey } = await generateKeyPair('ES256');
		const jwk = await exportJWK(publicKey);
		jwk.kid = 'test-es256-kid';
		jwk.alg = 'ES256';
		jwk.use = 'sig';

		const jwt = await new SignJWT({
			sub: 'u2',
			email: 'user@ezegatica.com',
			role: 'user',
			name: 'Eze EC',
			avatarType: 'gravatar',
			emailVerified: true,
		})
			.setProtectedHeader({ alg: 'ES256', kid: 'test-es256-kid' })
			.setIssuedAt()
			.setExpirationTime('15m')
			.sign(privateKey);

		const origFetch = globalThis.fetch;
		globalThis.fetch = (async () =>
			new Response(JSON.stringify({ keys: [jwk] }), {
				status: 200,
				headers: { 'Content-Type': 'application/json' },
			})) as typeof fetch;

		try {
			const client = new GatiAuthClient({
				issuerUrl: 'https://sso.eze.net.ar',
				appId: 'dashboard',
			});
			const res = await client.verifyAccessToken(jwt);
			expect(res.valid).toBe(true);
			expect(res.user?.id).toBe('u2');
			expect(res.user?.email).toBe('user@ezegatica.com');
		} finally {
			globalThis.fetch = origFetch;
		}
	});

	it('exchanges authorization codes and calls admin APIs', async () => {
		const calls: Array<{ url: string; method?: string }> = [];
		const mockFetch: typeof fetch = async (input, init) => {
			const url = typeof input === 'string' ? input : input.toString();
			calls.push({ url, method: init?.method });
			if (url.endsWith('/api/auth/token')) {
				return new Response(
					JSON.stringify({
						access_token: 'acc-1',
						refresh_token: 'ref-1',
						token_type: 'Bearer',
						expires_in: 900,
						user: {
							id: 'u1',
							email: 'eze@ezegatica.com',
							role: 'admin',
							displayName: 'Eze',
							emailVerified: true,
							avatarType: 'gravatar',
							avatarValue: null,
							avatarUrl: null,
						},
					}),
					{ status: 200 }
				);
			}
			if (url.endsWith('/api/apps')) {
				return new Response(JSON.stringify([]), { status: 200 });
			}
			return new Response('{}', { status: 404 });
		};

		const client = new GatiAuthClient({
			issuerUrl: 'https://sso.eze.net.ar',
			appId: 'dashboard',
			fetch: mockFetch,
		});
		const tokens = await client.exchangeCode({ code: 'abc', codeVerifier: 'xyz' });
		expect(tokens.access_token).toBe('acc-1');

		const admin = new GatiAdminClient({
			issuerUrl: 'https://sso.eze.net.ar',
			fetch: mockFetch,
		});
		const apps = await admin.listApps('acc-1');
		expect(apps).toEqual([]);
		expect(calls).toHaveLength(2);
	});

	it('rejects non-http(s) URLs in constructor, getLoginUrl, and getAccountUrl', () => {
		expect(
			() => new GatiAuthClient({ issuerUrl: 'javascript:alert(1)', appId: 'dashboard' })
		).toThrow();
		expect(
			() => new GatiAdminClient({ issuerUrl: 'data:text/html,hi' })
		).toThrow();

		const client = new GatiAuthClient({
			issuerUrl: 'https://sso.eze.net.ar',
			appId: 'dashboard',
		});
		expect(() => client.getLoginUrl({ redirectUri: 'javascript:alert(1)' })).toThrow();
		expect(() => client.getAccountUrl('javascript:alert(1)')).toThrow();
		expect(() => client.getAccountUrl('https://app.ezegatica.com/home')).not.toThrow();
	});

	it('enforces required claims (sub, exp) and optional issuer/audience in verifyAccessToken', async () => {
		const { privateKey, publicKey } = await generateKeyPair('ES256');
		const jwk = await exportJWK(publicKey);
		jwk.kid = 'sec-kid';
		jwk.alg = 'ES256';
		jwk.use = 'sig';

		const origFetch = globalThis.fetch;
		globalThis.fetch = (async () =>
			new Response(JSON.stringify({ keys: [jwk] }), {
				status: 200,
				headers: { 'Content-Type': 'application/json' },
			})) as typeof fetch;

		try {
			const client = new GatiAuthClient({
				issuerUrl: 'https://sso.eze.net.ar',
				appId: 'dashboard',
			});

			const noExp = await new SignJWT({ sub: 'u1', email: 'a@b.com' })
				.setProtectedHeader({ alg: 'ES256', kid: 'sec-kid' })
				.setIssuedAt()
				.sign(privateKey);
			expect((await client.verifyAccessToken(noExp)).valid).toBe(false);

			const noSub = await new SignJWT({ email: 'a@b.com' })
				.setProtectedHeader({ alg: 'ES256', kid: 'sec-kid' })
				.setIssuedAt()
				.setExpirationTime('15m')
				.sign(privateKey);
			expect((await client.verifyAccessToken(noSub)).valid).toBe(false);

			const withIss = await new SignJWT({ sub: 'u1', email: 'a@b.com' })
				.setProtectedHeader({ alg: 'ES256', kid: 'sec-kid' })
				.setIssuer('https://other.example')
				.setIssuedAt()
				.setExpirationTime('15m')
				.sign(privateKey);
			expect(
				(await client.verifyAccessToken(withIss, { issuer: 'https://sso.eze.net.ar' })).valid
			).toBe(false);
			expect(
				(await client.verifyAccessToken(withIss, { issuer: 'https://other.example' })).valid
			).toBe(true);
		} finally {
			globalThis.fetch = origFetch;
		}
	});
});
