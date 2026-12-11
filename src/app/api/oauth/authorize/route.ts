import { NextResponse } from "next/server";
import { z } from "zod";
import { getDb } from "@/db";
import { MCP_SCOPES, mcpScopesNeedMailbox } from "@/lib/api/scopes";
import { getCurrentUser } from "@/lib/auth/cookies";
import { getEnv } from "@/lib/cloudflare";
import { readableMailboxIds } from "@/lib/mcp/keys";
import { requireMailGrantConfirmation } from "@/lib/mcp/mail-grant";
import { oauthOrigin } from "@/lib/oauth/origin";
import { createAuthorizationCode, getOAuthClient } from "@/lib/oauth/store";
import { checkAuthorizationRequest, redirectWith } from "@/lib/oauth/utils";

const decisionSchema = z.object({
	decision: z.enum(["approve", "deny"]),
	// The authorization request exactly as the consent screen received it; it is checked again here.
	request: z.record(z.string(), z.string().max(4000)),
	scopes: z.array(z.enum(MCP_SCOPES)).max(MCP_SCOPES.length).default([]),
	mailboxIds: z.array(z.string().min(1)).max(30).default([]),
	canApproveOwnSends: z.boolean().default(false),
	stepUpToken: z.string().min(8).max(200).optional(),
});

const badRequest = (error: string) => NextResponse.json({ error }, { status: 400 });

/**
 * The consent screen's answer. Returns where to send the browser: back to the client with a code, or with
 * `access_denied`. Approving follows the same rules as creating an MCP key by hand in Settings.
 */
export async function POST(request: Request) {
	const env = getEnv();
	// getCurrentUser refuses a cookie on a cross-site POST, so another site cannot approve on the user's behalf.
	const user = await getCurrentUser(env, request);
	if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
	const parsed = decisionSchema.safeParse(await request.json().catch(() => null));
	if (!parsed.success) return badRequest("Invalid sign-in request");
	const { decision, canApproveOwnSends, stepUpToken } = parsed.data;
	const origin = oauthOrigin(env, request);
	const client = await getOAuthClient(env, parsed.data.request.client_id);
	const checked = checkAuthorizationRequest(parsed.data.request, client, origin);
	if (!client || !checked.ok) return checked.ok || !checked.redirect ? badRequest("This sign-in request is not valid") : NextResponse.json({ redirect: checked.redirect });
	const { redirectUri, state, codeChallenge, resource } = checked.request;
	if (decision === "deny") return NextResponse.json({ redirect: redirectWith(redirectUri, { error: "access_denied", error_description: "The user declined", state, iss: origin }) });

	const scopes = [...new Set(parsed.data.scopes)];
	const mailboxIds = [...new Set(parsed.data.mailboxIds)];
	const needsMailbox = mcpScopesNeedMailbox(scopes);
	if (!scopes.length) return badRequest("Choose at least one permission");
	if (needsMailbox && !mailboxIds.length) return badRequest("Choose a mailbox for mail permissions");
	if (canApproveOwnSends && !scopes.includes("mcp:request-send")) return badRequest("Give this key the mcp:request-send tool first");
	if ((await readableMailboxIds(getDb(env), user, mailboxIds)).length !== mailboxIds.length) return NextResponse.json({ error: "Mailbox not found" }, { status: 403 });
	// Approving its own sends is off unless ticked, and takes the confirmation Settings asks for that switch.
	if (needsMailbox || canApproveOwnSends) {
		const refused = await requireMailGrantConfirmation(env, request, user.id, stepUpToken, canApproveOwnSends ? "mcp_key.approve_own_sends" : undefined);
		if (refused) return refused;
	}
	const code = await createAuthorizationCode(env, { clientId: client.id, userId: user.id, redirectUri, codeChallenge, scopes, mailboxIds, resource, canApproveOwnSends });
	return NextResponse.json({ redirect: redirectWith(redirectUri, { code, state, iss: origin }) });
}
