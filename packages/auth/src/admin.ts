import { GatiAuthError } from './client';
import type {
	GatiAdminUser,
	GatiApp,
	GatiAppGroupAssignment,
	GatiUserGroup,
	GatiUserGroupDetail,
	UserRole,
} from './types';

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
	loginUrl?: string | null;
	isActive?: boolean;
	environments?: Array<{
		name: string;
		redirectUrl: string;
		appUrl?: string;
		loginUrl?: string | null;
		isDefault?: boolean;
		whitelistOnly?: boolean;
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
		const trimmed = options.issuerUrl.trim().replace(/\/$/, '');
		const parsed = new URL(trimmed);
		if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
			throw new Error('Invalid issuerUrl: only http and https URLs are allowed');
		}
		this.issuerUrl = trimmed;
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

	// --- User Groups Admin API ---

	listGroups(token: string): Promise<{ groups: GatiUserGroup[] }> {
		return this.request<{ groups: GatiUserGroup[] }>('/api/groups', token);
	}

	getGroup(token: string, groupId: string): Promise<{ group: GatiUserGroupDetail }> {
		return this.request<{ group: GatiUserGroupDetail }>(
			`/api/groups/${encodeURIComponent(groupId)}`,
			token
		);
	}

	createGroup(
		token: string,
		input: { id?: string; name: string; description?: string | null }
	): Promise<{ group: GatiUserGroup }> {
		return this.request<{ group: GatiUserGroup }>('/api/groups', token, {
			method: 'POST',
			body: JSON.stringify(input),
		});
	}

	deleteGroup(token: string, groupId: string): Promise<{ deleted: boolean; id: string }> {
		return this.request<{ deleted: boolean; id: string }>(
			`/api/groups/${encodeURIComponent(groupId)}`,
			token,
			{ method: 'DELETE' }
		);
	}

	addGroupMember(
		token: string,
		groupId: string,
		input: { userId?: string; email?: string }
	): Promise<{ group: GatiUserGroupDetail }> {
		return this.request<{ group: GatiUserGroupDetail }>(
			`/api/groups/${encodeURIComponent(groupId)}/members`,
			token,
			{ method: 'POST', body: JSON.stringify(input) }
		);
	}

	removeGroupMember(
		token: string,
		groupId: string,
		userId: string
	): Promise<{ group: GatiUserGroupDetail }> {
		return this.request<{ group: GatiUserGroupDetail }>(
			`/api/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}`,
			token,
			{ method: 'DELETE' }
		);
	}

	listAppGroups(
		token: string,
		appId: string,
		envName?: string
	): Promise<{ appId: string; envName: string | null; groups: GatiAppGroupAssignment[] }> {
		const path =
			envName && envName !== '*'
				? `/api/apps/${encodeURIComponent(appId)}/environments/${encodeURIComponent(envName)}/groups`
				: `/api/apps/${encodeURIComponent(appId)}/groups?env=*`;
		return this.request<{
			appId: string;
			envName: string | null;
			groups: GatiAppGroupAssignment[];
		}>(path, token);
	}

	setAppGroups(
		token: string,
		appId: string,
		groupIds: string[],
		envName = '*'
	): Promise<{ appId: string; envName: string; groups: GatiAppGroupAssignment[] }> {
		const path =
			envName && envName !== '*'
				? `/api/apps/${encodeURIComponent(appId)}/environments/${encodeURIComponent(envName)}/groups`
				: `/api/apps/${encodeURIComponent(appId)}/groups`;
		return this.request<{
			appId: string;
			envName: string;
			groups: GatiAppGroupAssignment[];
		}>(path, token, {
			method: 'PUT',
			body: JSON.stringify({ groupIds, envName }),
		});
	}
}
