import { getEnv } from "@/lib/cloudflare";
import { oauthError, oauthJson, oauthPreflight, oauthRateLimit, readOAuthForm } from "@/lib/oauth/http";
import { revokeMcpToken } from "@/lib/oauth/store";

/** RFC 7009 token revocation. Answers 200 whether or not the token existed, as the RFC asks. */
export async function POST(request: Request) {
	const env = getEnv();
	const limited = await oauthRateLimit(env, request);
	if (limited) return limited;
	const token = (await readOAuthForm(request))?.get("token");
	if (!token) return oauthError({ error: "invalid_request", description: "token is required" });
	await revokeMcpToken(env, token);
	return oauthJson({});
}

export const OPTIONS = oauthPreflight;
