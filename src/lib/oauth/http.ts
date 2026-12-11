import { NextResponse } from "next/server";
import { allowOAuthAttempt } from "@/lib/auth/rate-limit";
import type { OAuthError } from "./utils";

/**
 * Discovery, registration, token and revocation answer any origin: browser-based MCP clients call them directly,
 * and none of them reads a cookie, so allowing every origin exposes nothing a server-side client could not get.
 */
const CORS_HEADERS = {
	"Access-Control-Allow-Origin": "*",
	"Access-Control-Allow-Methods": "GET, POST, OPTIONS",
	"Access-Control-Allow-Headers": "Authorization, Content-Type, MCP-Protocol-Version",
	"Access-Control-Max-Age": "86400",
};

/** Token responses must not be cached (RFC 6749 §5.1); metadata can be. */
export function oauthJson(body: unknown, status = 200, cache = "no-store"): Response {
	return NextResponse.json(body, { status, headers: { ...CORS_HEADERS, "Cache-Control": cache } });
}

export function oauthError({ error, description }: OAuthError, status = 400): Response {
	return oauthJson({ error, error_description: description }, status);
}

export function oauthMetadata(body: unknown): Response {
	return oauthJson(body, 200, "public, max-age=3600");
}

export function oauthPreflight(): Response {
	return new Response(null, { status: 204, headers: CORS_HEADERS });
}

/** The public endpoints share the login rate limit per IP. Returns the response to send when over it. */
export async function oauthRateLimit(env: CloudflareEnv, request: Request): Promise<Response | null> {
	if (await allowOAuthAttempt(env, request)) return null;
	const response = oauthError({ error: "slow_down", description: "Too many requests" }, 429);
	response.headers.set("Retry-After", "60");
	return response;
}

/** Token and revocation requests are form-encoded (RFC 6749 §4.1.3, RFC 7009 §2.1). */
export async function readOAuthForm(request: Request): Promise<URLSearchParams | null> {
	const text = await request.text().catch(() => null);
	return text === null || text.length > 16_384 ? null : new URLSearchParams(text);
}
