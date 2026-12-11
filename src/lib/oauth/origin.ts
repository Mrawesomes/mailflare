import { expectedRequestOrigin } from "@/lib/auth/origin";

function appUrlOrigin(env: CloudflareEnv): string | null {
	const appUrl = env.APP_URL?.trim();
	if (!appUrl) return null;
	try { return new URL(appUrl).origin; } catch { return null; }
}

/**
 * The public origin that names this server in OAuth metadata (issuer, endpoints, resource). APP_URL wins, as it
 * does for `/mcp`'s own host check; otherwise the origin the browser or client used.
 */
export function oauthOrigin(env: CloudflareEnv, request: Request): string {
	return appUrlOrigin(env) ?? expectedRequestOrigin(request);
}

/** The same origin for a server component, which has the request headers but not the request. */
export function oauthOriginFromHeaders(env: CloudflareEnv, headers: Headers): string | null {
	const fromEnv = appUrlOrigin(env);
	if (fromEnv) return fromEnv;
	const host = headers.get("host")?.trim();
	if (!host) return null;
	// Without APP_URL, plain http is only assumed for a server on the user's own computer.
	const local = /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(host);
	const proto = headers.get("x-forwarded-proto")?.split(",")[0]?.trim() ?? (local ? "http" : "https");
	try { return new URL(`${proto === "http" ? "http" : "https"}://${host}`).origin; } catch { return null; }
}
