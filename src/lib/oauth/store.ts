import { and, eq, inArray, isNull, lt } from "drizzle-orm";
import { getDb } from "@/db";
import { oauthAuthorizationCodes, oauthClients, users } from "@/db/schema";
import { hashApiKey, parseScopes as parseStringArray } from "@/lib/api-keys";
import { findApiKeyForSecret } from "@/lib/api/find-api-key";
import { isMcpScope, mcpScopesNeedMailbox, type McpScope } from "@/lib/api/scopes";
import { newId } from "@/lib/ids";
import { createMcpKey, deleteMcpKey, readableMailboxIds } from "@/lib/mcp/keys";
import { AUTHORIZATION_CODE_TTL_SECONDS, clientDisplayName, isThisResource, redirectUriMatches, verifyPkce, type ClientRegistration, type OAuthError } from "./utils";

export type OAuthClient = { id: string; name: string; redirectUris: string[] };

/** Code exchange and revocation read what was just written, so they skip D1 read replicas. */
function primaryDb(env: CloudflareEnv) {
	return getDb({ DB: env.DB_PRIMARY ?? env.DB });
}

export async function registerOAuthClient(env: CloudflareEnv, client: ClientRegistration): Promise<OAuthClient & { createdAt: Date }> {
	const id = newId("mcpc");
	const createdAt = new Date();
	await getDb(env).insert(oauthClients).values({ id, name: client.name, redirectUris: JSON.stringify(client.redirectUris), createdAt });
	return { id, ...client, createdAt };
}

export async function getOAuthClient(env: CloudflareEnv, clientId: string | null | undefined): Promise<OAuthClient | null> {
	if (!clientId || clientId.length > 100) return null;
	const [row] = await getDb(env).select().from(oauthClients).where(eq(oauthClients.id, clientId)).limit(1);
	return row ? { id: row.id, name: row.name, redirectUris: parseStringArray(row.redirectUris) } : null;
}

/**
 * Stores what the user approved on the consent screen and returns the code for the client. Only the client ever
 * sees the code; the database keeps its hash. The caller has already checked the scopes, mailboxes and step-up.
 */
export async function createAuthorizationCode(env: CloudflareEnv, grant: {
	clientId: string;
	userId: string;
	redirectUri: string;
	codeChallenge: string;
	scopes: McpScope[];
	mailboxIds: string[];
	resource?: string;
	canApproveOwnSends: boolean;
}): Promise<string> {
	const code = `mfc_${newId()}${newId()}`;
	await getDb(env).insert(oauthAuthorizationCodes).values({
		id: await hashApiKey(code),
		clientId: grant.clientId,
		userId: grant.userId,
		redirectUri: grant.redirectUri,
		codeChallenge: grant.codeChallenge,
		scopes: JSON.stringify(grant.scopes),
		mailboxIds: JSON.stringify(grant.mailboxIds),
		resource: grant.resource ?? null,
		canApproveOwnSends: grant.canApproveOwnSends,
		expiresAt: new Date(Date.now() + AUTHORIZATION_CODE_TTL_SECONDS * 1000),
	});
	return code;
}

export type TokenRequest = {
	code: string;
	clientId: string;
	redirectUri: string | null;
	codeVerifier: string | null;
	resource: string | null;
	origin: string;
};

type CodeRow = typeof oauthAuthorizationCodes.$inferSelect;

const invalidGrant = (description: string): OAuthError => ({ error: "invalid_grant", description });
const sameResource = (a: string, b: string) => a.replace(/\/+$/, "") === b.replace(/\/+$/, "");

/** Everything the token request must prove about a code that was issued; null when it all holds. */
async function codeMismatch(row: CodeRow, request: TokenRequest): Promise<OAuthError | null> {
	if (row.expiresAt.getTime() < Date.now()) return invalidGrant("Unknown or expired code");
	if (row.clientId !== request.clientId) return invalidGrant("The code was issued to another client");
	if (!request.redirectUri || !redirectUriMatches(row.redirectUri, request.redirectUri)) return invalidGrant("redirect_uri does not match the authorization request");
	if (!(await verifyPkce(request.codeVerifier, row.codeChallenge))) return invalidGrant("code_verifier does not match the code_challenge");
	if (!isThisResource(request.resource, request.origin) || (request.resource && row.resource && !sameResource(request.resource, row.resource))) {
		return { error: "invalid_target", description: "The resource does not match the authorization request" };
	}
	return null;
}

/**
 * Trades a code for an access token. The code row is deleted before anything is checked, so a code works once even
 * when two requests race, and a failed attempt spends it (RFC 6749 §10.5). The token is a new MCP key with what the
 * user approved, listed and revocable under Settings → API keys like any other.
 */
export async function exchangeAuthorizationCode(env: CloudflareEnv, request: TokenRequest): Promise<{ ok: true; accessToken: string; scopes: McpScope[] } | ({ ok: false } & OAuthError)> {
	const fail = (error: OAuthError) => ({ ok: false as const, ...error });
	if (!request.code.startsWith("mfc_") || request.code.length > 200) return fail(invalidGrant("Unknown or expired code"));
	const db = primaryDb(env);
	const [row] = await db.delete(oauthAuthorizationCodes).where(eq(oauthAuthorizationCodes.id, await hashApiKey(request.code))).returning();
	if (!row) return fail(invalidGrant("Unknown or expired code"));
	const mismatch = await codeMismatch(row, request);
	if (mismatch) return fail(mismatch);

	const [user] = await db.select().from(users).where(eq(users.id, row.userId)).limit(1);
	if (!user || user.disabled || user.deletedAt) return fail(invalidGrant("The account that approved this sign-in is not available"));
	const [client] = await db.select({ id: oauthClients.id, name: oauthClients.name }).from(oauthClients).where(eq(oauthClients.id, row.clientId)).limit(1);
	if (!client) return fail(invalidGrant("Unknown client"));
	const scopes = parseStringArray(row.scopes).filter(isMcpScope);
	// Access could have changed in the minutes since consent; grant only what still holds.
	const mailboxIds = await readableMailboxIds(db, user, parseStringArray(row.mailboxIds));
	if (!scopes.length || (mcpScopesNeedMailbox(scopes) && !mailboxIds.length)) return fail(invalidGrant("The approved access is no longer available"));

	const canApproveOwnSends = row.canApproveOwnSends && scopes.includes("mcp:request-send");
	const { key } = await createMcpKey(db, { userId: user.id, name: clientDisplayName(client.name), scopes, mailboxIds, canApproveOwnSends });
	await db.update(oauthClients).set({ lastUsedAt: new Date() }).where(eq(oauthClients.id, client.id));
	return { ok: true, accessToken: key, scopes };
}

/**
 * RFC 7009 revocation: the client no longer needs its token, for example because the user removed the connector.
 * Presenting the key is the proof. Keys with admin scopes are never ones a sign-in created and are left alone.
 */
export async function revokeMcpToken(env: CloudflareEnv, token: string): Promise<void> {
	if (!token.startsWith("ep_") || token.length > 256) return;
	const db = primaryDb(env);
	const key = await findApiKeyForSecret(db, token, { kind: "mcp" });
	if (key && parseStringArray(key.scopes).every(isMcpScope)) await deleteMcpKey(db, key.id, key.userId);
}

/** Under D1's 100 bound parameters per statement. */
const BATCH_SIZE = 90;
const MAX_BATCHES = 50;
const UNUSED_CLIENT_TTL_MS = 24 * 60 * 60 * 1000;

/**
 * Registration is open by design (RFC 7591), so registrations that never completed a sign-in are removed after a
 * day. Clients that did sign someone in are kept: the client remembers its id and would otherwise fail later.
 */
export async function purgeUnusedOAuthClients(env: CloudflareEnv, now = new Date()): Promise<void> {
	const db = getDb(env);
	const cutoff = new Date(now.getTime() - UNUSED_CLIENT_TTL_MS);
	for (let batch = 0; batch < MAX_BATCHES; batch += 1) {
		const stale = await db.select({ id: oauthClients.id }).from(oauthClients).where(and(isNull(oauthClients.lastUsedAt), lt(oauthClients.createdAt, cutoff))).limit(BATCH_SIZE);
		if (stale.length === 0) break;
		await db.delete(oauthClients).where(inArray(oauthClients.id, stale.map((row) => row.id)));
		if (stale.length < BATCH_SIZE) break;
	}
}
