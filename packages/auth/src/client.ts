import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose';
import { generateCodeChallenge, generateCodeVerifier, generateState } from './pkce';
import type {
	GatiApp,
	GatiClientConfig,
	GatiLoginUrlOptions,
	GatiTokenResponse,
	GatiUser,
	UserRole,
} from './types';

export class GatiAuthError extends Error {
	constructor(
		message: string,
		public readonly status: number,
		public readonly code?: string
	) {
		super(message);
		this.name = 'GatiAuthError';
	}
}

function assertHttpUrl(raw: string, field: string): string {
	const trimmed = raw.trim().replace(/\/$/, '');
	let parsed: URL;
	try {
		parsed = new URL(trimmed);
	} catch {
		throw new Error(`Invalid ${field}: must be an absolute http(s) URL`);
	}
	if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
		throw new Error(`Invalid ${field}: only http and https URLs are allowed`);
	}
	return trimmed;
}

function isSafeHttpUrl(raw: string): boolean {
	if (!raw || /[\u0000-\u001f\u007f\\]/.test(raw)) return false;
	try {
		const parsed = new URL(raw);
		return parsed.protocol === 'http:' || parsed.protocol === 'https:';
	} catch {
		return false;
	}
}

export class GatiAuthClient {
	public readonly issuerUrl: string;
	public readonly loginUiUrl: string;
	public readonly appId: string;
	public readonly environment?: string;
	private readonly fetcher: typeof fetch;
	private jwks: ReturnType<typeof createRemoteJWKSet> | null = null;

	constructor(config: GatiClientConfig) {
		this.issuerUrl = assertHttpUrl(config.issuerUrl, 'issuerUrl');
		this.loginUiUrl = assertHttpUrl(config.loginUiUrl || config.issuerUrl, 'loginUiUrl');
		this.appId = config.appId;
		this.environment = config.environment;
		this.fetcher = config.fetch ?? ((...args) => fetch(...args));
	}

	private getJwks() {
		if (!this.jwks) {
			this.jwks = createRemoteJWKSet(new URL(`${this.issuerUrl}/.well-known/jwks.json`));
		}
		return this.jwks;
	}

	public getLoginUrl(options: GatiLoginUrlOptions = {}): string {
		const url = new URL(`${this.loginUiUrl}/login`);
		url.searchParams.set('app', this.appId);
		const envName = options.environment || this.environment;
		if (envName) url.searchParams.set('environment', envName);
		if (options.redirectUri) {
			if (!isSafeHttpUrl(options.redirectUri)) {
				throw new Error('Invalid redirectUri: only http and https URLs are allowed');
			}
			url.searchParams.set('redirect_uri', options.redirectUri);
		}
		if (options.state) url.searchParams.set('state', options.state);
		if (options.codeChallenge) {
			url.searchParams.set('code_challenge', options.codeChallenge);
			url.searchParams.set('code_challenge_method', options.codeChallengeMethod || 'S256');
		}
		return url.toString();
	}

	public getAccountUrl(returnTo?: string): string {
		const url = new URL(`${this.loginUiUrl}/account`);
		url.searchParams.set('app', this.appId);
		if (returnTo) {
			if (!isSafeHttpUrl(returnTo)) {
				throw new Error('Invalid returnTo: only http and https URLs are allowed');
			}
			url.searchParams.set('return_to', returnTo);
		}
		return url.toString();
	}

	public async createAuthorizationRequest(redirectUri?: string): Promise<{
		url: string;
		state: string;
		codeVerifier: string;
	}> {
		const codeVerifier = generateCodeVerifier();
		const codeChallenge = await generateCodeChallenge(codeVerifier);
		const state = generateState();
		const url = this.getLoginUrl({
			redirectUri,
			state,
			codeChallenge,
			codeChallengeMethod: 'S256',
		});
		return { url, state, codeVerifier };
	}

	public async getAppConfig(environment?: string): Promise<GatiApp> {
		const envName = environment || this.environment;
		const qs = envName ? `?environment=${encodeURIComponent(envName)}` : '';
		const res = await this.fetcher(
			`${this.issuerUrl}/api/apps/${encodeURIComponent(this.appId)}${qs}`
		);
		if (!res.ok) {
			throw new GatiAuthError('Failed to fetch app configuration', res.status);
		}
		return res.json() as Promise<GatiApp>;
	}

	public async exchangeCode(params: {
		code: string;
		codeVerifier?: string;
		redirectUri?: string;
	}): Promise<GatiTokenResponse> {
		const res = await this.fetcher(`${this.issuerUrl}/api/auth/token`, {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				grant_type: 'authorization_code',
				code: params.code,
				code_verifier: params.codeVerifier,
				redirect_uri: params.redirectUri,
			}),
		});
		const data = (await res.json().catch(() => ({}))) as Partial<GatiTokenResponse> & {
			error?: string;
			code?: string;
		};
		if (!res.ok || !data.access_token) {
			throw new GatiAuthError(
				data.error || 'Failed to exchange authorization code',
				res.status,
				data.code
			);
		}
		return data as GatiTokenResponse;
	}

	public async refreshToken(refreshToken: string): Promise<GatiTokenResponse> {
		const res = await this.fetcher(`${this.issuerUrl}/api/auth/token`, {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				grant_type: 'refresh_token',
				refresh_token: refreshToken,
				app: this.appId,
			}),
		});
		const data = (await res.json().catch(() => ({}))) as Partial<GatiTokenResponse> & {
			error?: string;
			code?: string;
		};
		if (!res.ok || !data.access_token) {
			throw new GatiAuthError(
				data.error || 'Failed to refresh access token',
				res.status,
				data.code
			);
		}
		return data as GatiTokenResponse;
	}

	public async logout(params: {
		accessToken?: string;
		refreshToken?: string;
	}): Promise<void> {
		await this.fetcher(`${this.issuerUrl}/api/auth/logout`, {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				access_token: params.accessToken,
				refresh_token: params.refreshToken,
			}),
		}).catch(() => undefined);
	}

	public async verifyAccessToken(
		token: string,
		options: { requireAdmin?: boolean; issuer?: string; audience?: string | string[] } = {}
	): Promise<{ valid: boolean; user?: GatiUser; payload?: JWTPayload }> {
		try {
			const verifyOptions: Parameters<typeof jwtVerify>[2] = {
				algorithms: ['ES256', 'RS256'],
				requiredClaims: ['sub', 'exp'],
			};
			if (options.issuer) {
				verifyOptions.issuer = options.issuer;
			}
			if (options.audience) {
				verifyOptions.audience = options.audience;
			}
			const { payload } = await jwtVerify(token, this.getJwks(), verifyOptions);

			if (typeof payload.sub !== 'string' || !payload.sub.trim()) {
				return { valid: false };
			}

			const role = (payload.role as UserRole) || 'user';
			if (options.requireAdmin && role !== 'admin') {
				return { valid: false };
			}

			const user: GatiUser = {
				id: payload.sub,
				email: String(payload.email || ''),
				role,
				displayName: typeof payload.name === 'string' ? payload.name : null,
				emailVerified: Boolean(payload.emailVerified),
				avatarType:
					payload.avatarType === 'emoji' ||
					payload.avatarType === 'google' ||
					payload.avatarType === 'gravatar'
						? payload.avatarType
						: 'gravatar',
				avatarValue: typeof payload.avatarValue === 'string' ? payload.avatarValue : null,
				avatarUrl: typeof payload.avatarUrl === 'string' ? payload.avatarUrl : null,
			};

			return { valid: true, user, payload };
		} catch {
			return { valid: false };
		}
	}
}
