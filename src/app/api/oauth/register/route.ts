import { getEnv } from "@/lib/cloudflare";
import { readJsonBody } from "@/lib/http/request";
import { oauthError, oauthJson, oauthPreflight, oauthRateLimit } from "@/lib/oauth/http";
import { registerOAuthClient } from "@/lib/oauth/store";
import { validateClientRegistration } from "@/lib/oauth/utils";

/**
 * RFC 7591 dynamic client registration, which MCP clients such as Claude use before the first sign-in. A
 * registration grants nothing: the user still signs in and chooses what the client may do.
 */
export async function POST(request: Request) {
	const env = getEnv();
	const limited = await oauthRateLimit(env, request);
	if (limited) return limited;
	const checked = validateClientRegistration(await readJsonBody(request, 16_384).catch(() => null));
	if (!checked.ok) return oauthError(checked);
	const client = await registerOAuthClient(env, checked.client);
	return oauthJson({
		client_id: client.id,
		client_id_issued_at: Math.floor(client.createdAt.getTime() / 1000),
		client_name: client.name,
		redirect_uris: client.redirectUris,
		grant_types: ["authorization_code"],
		response_types: ["code"],
		token_endpoint_auth_method: "none",
	}, 201);
}

export const OPTIONS = oauthPreflight;
