import { GatiAuthError } from './client';
import type { GatiAdminUser, GatiApp, UserRole } from './types';

export interface UpsertAppInput {
	id?: string;
	title: string;
	redirectUrl: string;
	allowedRedirectUrls?: string[];
	backgroundColor?: string;
	logoUrl?: string;
	adminOnly?: boolean;
	whitelistOnly?: boolean;
	appUrl?: string;
	isActive?: boolean;
	environments?: Array<{
		name: string;
		redirectUrl: string;
		appUrl?: string;
		isDefault?: boolean;
	}>;
}

export interface GatiWhitelistEntry {
	email: string;
	addedBy: string | null;
	createdAt: number;
}

export class GatiAdminClient {
	private readonly issuerUrl: string;
	private readonly fetcher: typeof fetch;

	constructor(options: { issuerUrl: string; fetch?: typeof fetch }) {
		this.issuerUrl = options.issuerUrl.replace(/\/$/, '');
		this.fetcher = options.fetch ?? ((...args) => fetch(...args));
	}

	private async request<T>(
		path: string,
		token: string,
		init: RequestInit = {}
	): Promise<T> {
		const res = await this.fetcher(`${this.issuerUrl}${path}`, {
			...init,
			headers: {
				'Content-Type': 'application/json',
				Authorization: `Bearer ${token}`,
				...(init.headers || {}),
			},
		});
		const data = await res.json().catch(() => ({}));
		if (!res.ok) {
			throw new GatiAuthError(
				(data as { error?: string }).error || `Request failed (${res.status})`,
				res.status,
				(data as { code?: string }).code
			);
		}
		return data as T;
	}

	// --- Users Admin API ---

	listUsers(token: string): Promise<GatiAdminUser[]> {
		return this.request<GatiAdminUser[]>('/api/users', token);
	}

	changeUserRole(token: string, userId: string, role: UserRole): Promise<{ message: string }> {
		return this.request<{ message: string }>(
			`/api/users/${encodeURIComponent(userId)}/change-role`,
			token,
			{ method: 'POST', body: JSON.stringify({ role }) }
		);
	}

	verifyUser(token: string, userId: string): Promise<{ message: string }> {
		return this.request<{ message: string }>(
			`/api/users/${encodeURIComponent(userId)}/verify`,
			token,
			{ method: 'POST' }
		);
	}

	revokeUserSessions(token: string, userId: string): Promise<{ message: string }> {
		return this.request<{ message: string }>(
			`/api/users/${encodeURIComponent(userId)}/tokens`,
			token,
			{ method: 'DELETE' }
		);
	}

	unverifyUser(token: string, userId: string): Promise<{ message: string }> {
		return this.request<{ message: string }>(
			`/api/users/${encodeURIComponent(userId)}/unverify`,
			token,
			{ method: 'POST' }
		);
	}

	setUserDisabled(
		token: string,
		userId: string,
		disabled: boolean
	): Promise<{ id: string; isDisabled: boolean }> {
		return this.request<{ id: string; isDisabled: boolean }>(
			`/api/users/${encodeURIComponent(userId)}/status`,
			token,
			{ method: 'POST', body: JSON.stringify({ disabled }) }
		);
	}

	disableUser2FA(token: string, userId: string): Promise<{ id: string; totpEnabled: boolean }> {
		return this.request<{ id: string; totpEnabled: boolean }>(
			`/api/users/${encodeURIComponent(userId)}/disable-2fa`,
			token,
			{ method: 'POST' }
		);
	}

	deleteUser(token: string, userId: string): Promise<{ deleted: boolean; id: string }> {
		return this.request<{ deleted: boolean; id: string }>(
			`/api/users/${encodeURIComponent(userId)}`,
			token,
			{ method: 'DELETE' }
		);
	}

	// --- Apps Admin API ---

	listApps(token: string): Promise<GatiApp[]> {
		return this.request<GatiApp[]>('/api/apps', token);
	}

	createApp(token: string, input: UpsertAppInput & { id: string }): Promise<GatiApp> {
		return this.request<GatiApp>('/api/apps', token, {
			method: 'POST',
			body: JSON.stringify(input),
		});
	}

	updateApp(
		token: string,
		appId: string,
		input: Partial<UpsertAppInput>
	): Promise<GatiApp> {
		return this.request<GatiApp>(`/api/apps/${encodeURIComponent(appId)}`, token, {
			method: 'PUT',
			body: JSON.stringify(input),
		});
	}

	deleteApp(token: string, appId: string): Promise<{ deleted: boolean; id: string }> {
		return this.request<{ deleted: boolean; id: string }>(
			`/api/apps/${encodeURIComponent(appId)}`,
			token,
			{ method: 'DELETE' }
		);
	}

	// --- Whitelist Admin API ---

	listAppWhitelist(
		token: string,
		appId: string
	): Promise<{ appId: string; entries: GatiWhitelistEntry[] }> {
		return this.request<{ appId: string; entries: GatiWhitelistEntry[] }>(
			`/api/apps/${encodeURIComponent(appId)}/whitelist`,
			token
		);
	}

	addAppWhitelist(
		token: string,
		appId: string,
		emails: string[]
	): Promise<{ appId: string; entries: GatiWhitelistEntry[] }> {
		return this.request<{ appId: string; entries: GatiWhitelistEntry[] }>(
			`/api/apps/${encodeURIComponent(appId)}/whitelist`,
			token,
			{ method: 'POST', body: JSON.stringify({ emails }) }
		);
	}

	removeAppWhitelist(
		token: string,
		appId: string,
		email: string
	): Promise<{ deleted: boolean; email: string; entries: GatiWhitelistEntry[] }> {
		return this.request<{ deleted: boolean; email: string; entries: GatiWhitelistEntry[] }>(
			`/api/apps/${encodeURIComponent(appId)}/whitelist/${encodeURIComponent(email)}`,
			token,
			{ method: 'DELETE' }
		);
	}
}
