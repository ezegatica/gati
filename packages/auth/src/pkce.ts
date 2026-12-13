function base64UrlEncode(bytes: Uint8Array): string {
	let binary = '';
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function generateRandomString(byteLength = 32): string {
	const bytes = new Uint8Array(byteLength);
	crypto.getRandomValues(bytes);
	return base64UrlEncode(bytes);
}

export function generateCodeVerifier(): string {
	return generateRandomString(32);
}

export function generateState(): string {
	return generateRandomString(16);
}

export async function generateCodeChallenge(codeVerifier: string): Promise<string> {
	const data = new TextEncoder().encode(codeVerifier);
	const digest = await crypto.subtle.digest('SHA-256', data);
	return base64UrlEncode(new Uint8Array(digest));
}

export async function computeGravatarUrl(email: string, size = 200): Promise<string> {
	const normalized = email.trim().toLowerCase();
	const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(normalized));
	const hex = Array.from(new Uint8Array(digest))
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');
	return `https://www.gravatar.com/avatar/${hex}?s=${size}&d=identicon`;
}
