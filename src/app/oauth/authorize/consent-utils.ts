import { authFetch } from "@/lib/auth/client";
import { requestError } from "@/lib/http/client-error";
import type { McpScope } from "@/lib/api/scopes";

/** Sends the consent decision and returns the address to send the browser to (the client's redirect URI). */
export async function submitConsent(input: {
	decision: "approve" | "deny";
	request: Record<string, string>;
	scopes: McpScope[];
	mailboxIds: string[];
	canApproveOwnSends: boolean;
	stepUpToken?: string;
}): Promise<string> {
	// With a step-up token, a 401 means that proof was refused, not that the session ended.
	const response = await authFetch("/api/oauth/authorize", {
		method: "POST",
		...(input.stepUpToken ? { redirectOnUnauthorized: false } : {}),
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify(input),
	});
	const data = (await response.json().catch(() => ({}))) as { error?: unknown; redirect?: unknown };
	if (!response.ok || typeof data.redirect !== "string") throw requestError(data, "Could not complete the sign-in");
	return data.redirect;
}
