import { getSessionTokenFromRequestHeaders } from "@/lib/auth/session";
import { consumeStepUpGrant } from "@/lib/auth/webauthn/grants";
import { authError } from "@/lib/http/auth-error";
import type { StepUpAction } from "@/lib/auth/webauthn/step-up-types";

/**
 * Granting an MCP key access to mail needs a fresh confirmation, as personal API keys do. Returns the response to
 * send when the confirmation is missing or refused, or null when it holds. Letting the key approve its own sends
 * takes the confirmation Settings asks for that switch instead.
 */
export async function requireMailGrantConfirmation(env: CloudflareEnv, request: Request, userId: string, stepUpToken: string | undefined, action: StepUpAction = "api_key.create"): Promise<Response | null> {
	const sessionToken = getSessionTokenFromRequestHeaders(request);
	if (!stepUpToken || !sessionToken) return authError("verification_required", 400);
	const confirmed = await consumeStepUpGrant(env, { token: stepUpToken, userId, sessionToken, action });
	return confirmed ? null : authError("verification_required", 401);
}
