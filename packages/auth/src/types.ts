export type UserRole = 'admin' | 'user';
export type AvatarType = 'emoji' | 'gravatar' | 'google';

export interface GatiUser {
	id: string;
	email: string;
	role: UserRole;
	displayName: string | null;
	emailVerified: boolean;
	avatarType: AvatarType;
	avatarValue: string | null;
	avatarUrl: string | null;
	googleLinked?: boolean;
	googlePicture?: string | null;
	hasPassword?: boolean;
	totpEnabled?: boolean;
	createdAt?: number;
}

export interface GatiApp {
	id: string;
	title: string;
	redirectUrl: string;
	allowedRedirectUrls: string[];
	backgroundColor: string;
	logoUrl: string;
	adminOnly: boolean;
	whitelistOnly: boolean;
	appUrl: string;
	isActive: boolean;
}

export interface GatiAdminUser extends GatiUser {
	totpEnabled: boolean;
	passkeysCount: number;
	activeSessions: number;
	loginMethod: 'password' | 'google' | 'both' | 'none';
	createdAt: number;
}

export interface GatiTokenResponse {
	access_token: string;
	refresh_token: string;
	token_type: 'Bearer';
	expires_in: number;
	user: GatiUser;
}

export interface GatiSession {
	user: GatiUser;
	accessToken: string;
	expiresAt?: number;
}

export interface GatiClientConfig {
	/** Base URL of the Gati Auth backend (e.g., https://sso.eze.net.ar or http://127.0.0.1:8787) */
	issuerUrl: string;
	/** Optional frontend login UI origin if different in local dev (e.g., http://localhost:5173) */
	loginUiUrl?: string;
	/** Registered application ID in Gati Auth */
	appId: string;
	/** Optional custom fetch implementation */
	fetch?: typeof fetch;
}

export interface GatiLoginUrlOptions {
	redirectUri?: string;
	state?: string;
	codeChallenge?: string;
	codeChallengeMethod?: 'S256';
}
