import { describe, expect, it } from 'vitest';
import { NextRequest } from 'next/server';
import { createGatiAuthHandlers } from '../src/nextjs';

describe('@gati/auth nextjs security guards', () => {
	const handlers = createGatiAuthHandlers({
		issuerUrl: 'https://sso.eze.net.ar',
		appId: 'test-app',
		defaultRedirect: '/dashboard',
	});

	it('blocks backslash open redirects in login next param', async () => {
		const req = new NextRequest('https://app.ezegatica.com/api/auth/login?next=/%5Cevil.com');
		const res = await handlers.GET(req);
		expect(res.status).toBe(302);
		const pkceCookie = res.cookies.get('gati_pkce');
		expect(pkceCookie).toBeDefined();
		const parsed = JSON.parse(pkceCookie!.value) as { next: string };
		expect(parsed.next).toBe('/dashboard');
	});

	it('rejects cross-origin POST logout requests', async () => {
		const req = new NextRequest('https://app.ezegatica.com/api/auth/logout', {
			method: 'POST',
			headers: { origin: 'https://evil.example' },
		});
		const res = await handlers.POST(req);
		expect(res.status).toBe(403);
	});

	it('clears pkce cookie on invalid OAuth callback state', async () => {
		const req = new NextRequest('https://app.ezegatica.com/api/auth/callback?code=abc&state=wrong', {
			headers: {
				cookie: `gati_pkce=${encodeURIComponent(JSON.stringify({ state: 'expected', codeVerifier: 'v' }))}`,
			},
		});
		const res = await handlers.GET(req);
		expect(res.status).toBe(302);
		expect(res.headers.get('location')).toContain('error=invalid_state');
	});

	it('sets security headers on /api/auth/session', async () => {
		const req = new NextRequest('https://app.ezegatica.com/api/auth/session');
		const res = await handlers.GET(req);
		expect(res.status).toBe(401);
		expect(res.headers.get('x-content-type-options')).toBe('nosniff');
		expect(res.headers.get('cache-control')).toBe('no-store');
	});
});
