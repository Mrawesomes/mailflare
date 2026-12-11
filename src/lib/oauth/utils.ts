/**
 * Pure helpers for MCP sign-in: the OAuth 2.1 authorization code flow with PKCE, RFC 8414 and RFC 9728 discovery
 * and RFC 7591 dynamic client registration, as the MCP authorization specification asks of a remote server.
 * Nothing here touches the database or the request environment, so tests import it directly.
 */
import { isMcpScope, type McpScope } from "@/lib/api/scopes";

/** What the consent screen ticks when the client asks for nothing in particular: read, draft and ask to send. */
export const DEFAULT_SCOPES: McpScope[] = ["mcp:read", "mcp:draft", "mcp:request-send"];

export const AUTHORIZATION_CODE_TTL_SECONDS = 300;
const MAX_REDIRECT_URIS = 10;
const MAX_CLIENT_NAME_LENGTH = 100;
const MAX_URI_LENGTH = 2000;
const MAX_STATE_LENGTH = 1000;
const DEFAULT_CLIENT_NAME = "MCP client";
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export const OAUTH_PATHS = {
	authorize: "/oauth/authorize",
	token: "/api/oauth/token",
	register: "/api/oauth/register",
	revoke: "/api/oauth/revoke",
	resource: "/mcp",
} as const;

export type OAuthError = { error: string; description: string };

function parseUrl(value: string): URL | null {
	try { return new URL(value); } catch { return null; }
}

/** Space-separated `scope` from the client. Unknown scopes (admin ones included) are ignored; none known means the defaults. */
export function parseRequestedScopes(scope: string | null | undefined): McpScope[] {
	const known = [...new Set((scope ?? "").split(/\s+/).filter(isMcpScope))];
	return known.length ? known : [...DEFAULT_SCOPES];
}

/** https, or http on a loopback address for apps on the user's own computer (OAuth 2.1 §8.4.2). No fragment or user info. */
export function isAllowedRedirectUri(value: string): boolean {
	const url = value.length <= MAX_URI_LENGTH ? parseUrl(value) : null;
	if (!url || url.hash || url.username || url.password) return false;
	return url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname));
}

/** The client's name as the consent screen shows it and its key is called: no control or text-direction characters. */
export function clientDisplayName(value: unknown): string {
	const cleaned = typeof value === "string"
		? value.replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]/g, "").replace(/\s+/g, " ").trim().slice(0, MAX_CLIENT_NAME_LENGTH)
		: "";
	return cleaned || DEFAULT_CLIENT_NAME;
}

export type ClientRegistration = { name: string; redirectUris: string[] };

/** Validates an RFC 7591 registration request. Only public clients using the authorization code flow are accepted. */
export function validateClientRegistration(body: unknown): { ok: true; client: ClientRegistration } | ({ ok: false } & OAuthError) {
	const invalid = (error: string, description: string) => ({ ok: false as const, error, description });
	if (!body || typeof body !== "object" || Array.isArray(body)) return invalid("invalid_client_metadata", "Send the client metadata as a JSON object");
	const { redirect_uris: uris, grant_types: grantTypes, response_types: responseTypes, client_name: name } = body as Record<string, unknown>;
	if (!Array.isArray(uris) || uris.length === 0 || uris.length > MAX_REDIRECT_URIS) return invalid("invalid_redirect_uri", `Register between 1 and ${MAX_REDIRECT_URIS} redirect_uris`);
	if (!uris.every((uri) => typeof uri === "string" && isAllowedRedirectUri(uri))) return invalid("invalid_redirect_uri", "Redirect URIs must use https, or http on localhost, without a fragment");
	if (grantTypes !== undefined && !(Array.isArray(grantTypes) && grantTypes.includes("authorization_code"))) return invalid("invalid_client_metadata", "Only the authorization_code grant is supported");
	if (responseTypes !== undefined && !(Array.isArray(responseTypes) && responseTypes.includes("code"))) return invalid("invalid_client_metadata", "Only the code response type is supported");
	return { ok: true, client: { name: clientDisplayName(name), redirectUris: [...new Set(uris as string[])] } };
}

/** A PKCE S256 challenge is a base64url SHA-256 digest: 43 characters. */
function isValidCodeChallenge(value: string | undefined): value is string {
	return typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value);
}

/** RFC 7636 §4.1: 43 to 128 unreserved characters. */
function isValidCodeVerifier(value: string | null | undefined): value is string {
	return typeof value === "string" && /^[A-Za-z0-9._~-]{43,128}$/.test(value);
}

export async function s256(verifier: string): Promise<string> {
	const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
	return btoa(String.fromCharCode(...digest)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Compares every character whatever matches, so the time taken says nothing about the challenge. */
export async function verifyPkce(verifier: string | null | undefined, challenge: string): Promise<boolean> {
	if (!isValidCodeVerifier(verifier)) return false;
	const actual = await s256(verifier);
	if (actual.length !== challenge.length) return false;
	let diff = 0;
	for (let index = 0; index < actual.length; index += 1) diff |= actual.charCodeAt(index) ^ challenge.charCodeAt(index);
	return diff === 0;
}

export function mcpResourceUrl(origin: string): string {
	return `${origin}${OAUTH_PATHS.resource}`;
}

/**
 * RFC 8707 resource indicator. Absent is fine; when present it must name this server's MCP endpoint or the server
 * itself (a trailing slash allowed), so a token is never minted for someone else's resource.
 */
export function isThisResource(resource: string | null | undefined, origin: string): boolean {
	if (!resource) return true;
	const trimmed = resource.replace(/\/+$/, "");
	return trimmed === mcpResourceUrl(origin) || trimmed === origin;
}

/** RFC 9728 protected resource metadata for `/mcp`. */
export function protectedResourceMetadata(origin: string) {
	return {
		resource: mcpResourceUrl(origin),
		authorization_servers: [origin],
		bearer_methods_supported: ["header"],
		resource_name: "Mailflare",
	};
}

/** RFC 8414 authorization server metadata. */
export function authorizationServerMetadata(origin: string) {
	return {
		issuer: origin,
		authorization_endpoint: `${origin}${OAUTH_PATHS.authorize}`,
		token_endpoint: `${origin}${OAUTH_PATHS.token}`,
		registration_endpoint: `${origin}${OAUTH_PATHS.register}`,
		revocation_endpoint: `${origin}${OAUTH_PATHS.revoke}`,
		response_types_supported: ["code"],
		grant_types_supported: ["authorization_code"],
		code_challenge_methods_supported: ["S256"],
		token_endpoint_auth_methods_supported: ["none"],
		revocation_endpoint_auth_methods_supported: ["none"],
	};
}

/** The `WWW-Authenticate` value `/mcp` answers a missing or bad token with, pointing clients at discovery. */
export function mcpChallenge(origin: string): string {
	return `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource${OAUTH_PATHS.resource}"`;
}

/** Exact match, except that a loopback http URI may use any port (OAuth 2.1 §8.4.2): local apps pick a free port each time. */
export function redirectUriMatches(registered: string, presented: string): boolean {
	if (registered === presented) return true;
	const a = parseUrl(registered);
	const b = parseUrl(presented);
	if (!a || !b || a.protocol !== "http:" || b.protocol !== "http:" || !LOOPBACK_HOSTS.has(a.hostname)) return false;
	return a.hostname === b.hostname && a.pathname === b.pathname && a.search === b.search && !b.hash && !b.username && !b.password;
}

/** Adds parameters to a registered redirect URI, keeping any query it already has. */
export function redirectWith(redirectUri: string, params: Record<string, string | undefined>): string {
	const url = new URL(redirectUri);
	for (const [key, value] of Object.entries(params)) if (value !== undefined) url.searchParams.set(key, value);
	return url.toString();
}

/** An authorization request that passed every check. */
export type AuthorizationRequest = {
	redirectUri: string;
	codeChallenge: string;
	state?: string;
	scopes: McpScope[];
	resource?: string;
};

export type AuthorizationCheck = { ok: true; request: AuthorizationRequest } | { ok: false; redirect?: string };

/**
 * Checks the query of `/oauth/authorize` against the registered client. A problem with the client or its redirect
 * URI comes back without `redirect` and is shown on the page (RFC 6749 §4.1.2.1); any other goes back to the client.
 */
export function checkAuthorizationRequest(params: Record<string, string | undefined>, client: { id: string; redirectUris: string[] } | null, origin: string): AuthorizationCheck {
	if (!client || params.client_id !== client.id) return { ok: false };
	const redirectUri = params.redirect_uri ?? (client.redirectUris.length === 1 ? client.redirectUris[0] : undefined);
	if (!redirectUri || !client.redirectUris.some((registered) => redirectUriMatches(registered, redirectUri))) return { ok: false };
	const refuse = (error: string, description: string): AuthorizationCheck => ({ ok: false, redirect: redirectWith(redirectUri, { error, error_description: description, state: params.state, iss: origin }) });
	if (params.response_type !== "code") return refuse("unsupported_response_type", "Only response_type=code is supported");
	if (params.code_challenge_method !== "S256" || !isValidCodeChallenge(params.code_challenge)) return refuse("invalid_request", "PKCE with code_challenge_method=S256 is required");
	if (!isThisResource(params.resource, origin)) return refuse("invalid_target", "This server only issues tokens for its own MCP endpoint");
	if ((params.state?.length ?? 0) > MAX_STATE_LENGTH) return refuse("invalid_request", "state is too long");
	return { ok: true, request: { redirectUri, codeChallenge: params.code_challenge, state: params.state, scopes: parseRequestedScopes(params.scope), resource: params.resource || undefined } };
}

/**
 * Where login may send the browser back to (`/login?next=`). Only the consent screen qualifies, so the parameter
 * cannot bounce someone to an arbitrary page.
 */
export function isOAuthResumePath(value: string | null | undefined): value is string {
	return typeof value === "string" && value.length <= 4000 && value.startsWith(`${OAUTH_PATHS.authorize}?`) && !/[\\\u0000-\u001f]/.test(value);
}
