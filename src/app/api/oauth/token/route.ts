import { getEnv } from "@/lib/cloudflare";
import { oauthError, oauthJson, oauthPreflight, oauthRateLimit, readOAuthForm } from "@/lib/oauth/http";
import { oauthOrigin } from "@/lib/oauth/origin";
import { exchangeAuthorizationCode } from "@/lib/oauth/store";

/**
 * Token endpoint for MCP sign-in: the authorization code grant with PKCE, nothing else. The access token is an MCP
 * key that lasts until the user revokes it under Settings → API keys, or the client revokes it.
 */
export async function POST(request: Request) {
	const env = getEnv();
	const limited = await oauthRateLimit(env, request);
	if (limited) return limited;
	const form = await readOAuthForm(request);
	if (form?.get("grant_type") !== "authorization_code") return oauthError({ error: "unsupported_grant_type", description: "Only the authorization_code grant is supported" });
	const clientId = form.get("client_id");
	const code = form.get("code");
	if (!clientId || !code) return oauthError({ error: "invalid_request", description: "client_id and code are required" });
	const result = await exchangeAuthorizationCode(env, {
		code,
		clientId,
		redirectUri: form.get("redirect_uri"),
		codeVerifier: form.get("code_verifier"),
		resource: form.get("resource"),
		origin: oauthOrigin(env, request),
	});
	if (!result.ok) return oauthError(result);
	return oauthJson({ access_token: result.accessToken, token_type: "Bearer", scope: result.scopes.join(" ") });
}

export const OPTIONS = oauthPreflight;
