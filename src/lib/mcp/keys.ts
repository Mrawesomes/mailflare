import { and, eq } from "drizzle-orm";
import type { AppDatabase } from "@/db";
import { agentSendApprovals, apiKeys, mcpKeyMailboxes } from "@/db/schema";
import { generateApiKey, scopesToJson } from "@/lib/api-keys";
import type { McpScope } from "@/lib/api/scopes";
import type { SessionUser } from "@/lib/auth/types";
import { newId } from "@/lib/ids";
import { getMailboxAccessLevel } from "@/lib/mailboxes/access";

// Shared by Settings and MCP sign-in, and reached from scheduled jobs, so nothing here may import next/*.

/** The given mailboxes that the user can read now, without repeats. */
export async function readableMailboxIds(db: AppDatabase, user: SessionUser, mailboxIds: readonly string[]): Promise<string[]> {
	const readable: string[] = [];
	for (const mailboxId of new Set(mailboxIds)) if ((await getMailboxAccessLevel(db, user, mailboxId))?.canRead) readable.push(mailboxId);
	return readable;
}

/** Creates an MCP key limited to the given mailboxes. The full key is returned once and never stored. */
export async function createMcpKey(db: AppDatabase, input: { userId: string; name: string; scopes: readonly McpScope[]; mailboxIds: readonly string[]; canApproveOwnSends?: boolean }) {
	const { fullKey, prefix, hash, sha256 } = await generateApiKey();
	const id = newId("key");
	await db.insert(apiKeys).values({ id, kind: "mcp", userId: input.userId, name: input.name, prefix, keyHash: hash, keySha256: sha256, scopes: scopesToJson([...new Set(input.scopes)]), canApproveOwnSends: input.canApproveOwnSends ?? false });
	if (input.mailboxIds.length) await db.insert(mcpKeyMailboxes).values(input.mailboxIds.map((mailboxId) => ({ keyId: id, mailboxId })));
	return { id, prefix, key: fullKey };
}

/** Deletes one of the user's MCP keys and cancels the send reviews it is still waiting on. */
export async function deleteMcpKey(db: AppDatabase, keyId: string, userId: string): Promise<void> {
	await db.update(agentSendApprovals).set({ status: "cancelled" }).where(and(eq(agentSendApprovals.requestKeyId, keyId), eq(agentSendApprovals.status, "pending")));
	await db.delete(apiKeys).where(and(eq(apiKeys.id, keyId), eq(apiKeys.userId, userId), eq(apiKeys.kind, "mcp")));
}
