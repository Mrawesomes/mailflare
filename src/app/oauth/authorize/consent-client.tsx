"use client";

import { useState } from "react";
import { Link2 } from "@/components/icons";
import { AuthShell } from "@/components/auth/auth-shell";
import { useLanguage } from "@/components/language-provider";
import { MCP_KEY_SCOPES } from "@/components/settings/api-keys-settings-utils";
import { useSecurityStatus } from "@/components/settings/security-status-store";
import { StepUpDialog } from "@/components/settings/step-up-dialog";
import { Alert, Button, Checkbox, InfoRow } from "@/design-system";
import { mcpScopesNeedMailbox, type McpScope } from "@/lib/api/scopes";
import { ClientRequestError } from "@/lib/http/client-error";
import { submitConsent } from "./consent-utils";

export type ConsentMailbox = { id: string; address: string };

/**
 * The consent screen of MCP sign-in. The client's name is whatever it registered, so the screen also shows the
 * host the browser returns to, which the client cannot fake.
 */
export function ConsentClient({ clientName, keyName, returnHost, email, request, requestedScopes, mailboxes }: {
	clientName: string;
	keyName: string;
	returnHost: string;
	email: string;
	request: Record<string, string>;
	requestedScopes: McpScope[];
	mailboxes: ConsentMailbox[];
}) {
	const { t } = useLanguage();
	const { status } = useSecurityStatus();
	const [scopes, setScopes] = useState<McpScope[]>(requestedScopes);
	const [mailboxIds, setMailboxIds] = useState<string[]>(mailboxes.length === 1 ? [mailboxes[0].id] : []);
	const [ownSends, setOwnSends] = useState(false);
	const [confirming, setConfirming] = useState(false);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const needsMailbox = mcpScopesNeedMailbox(scopes);
	const canApproveOwnSends = ownSends && scopes.includes("mcp:request-send");
	const canApprove = scopes.length > 0 && (!needsMailbox || mailboxIds.length > 0);

	async function decide(decision: "approve" | "deny", stepUpToken?: string) {
		setBusy(true);
		setError(null);
		try {
			const redirect = await submitConsent({ decision, request, scopes, mailboxIds, canApproveOwnSends, stepUpToken });
			window.location.assign(redirect);
		} catch (cause) {
			setBusy(false);
			// A refused confirmation is the dialog's to explain; anything else belongs on the page.
			if (cause instanceof ClientRequestError && cause.code && stepUpToken) throw cause;
			setError(t("oauth.consent.failed"));
		}
	}

	function approve() {
		if (needsMailbox) setConfirming(true);
		else void decide("approve");
	}

	return <AuthShell icon={Link2} title={t("oauth.consent.title", { client: clientName })} description={t("oauth.consent.description", { client: clientName, email })}>
		<div className="space-y-6">
			<InfoRow>
				<span className="text-sm text-fg-muted">{t("oauth.consent.returnTo", { host: returnHost })}</span>
			</InfoRow>
			<fieldset className="space-y-2">
				<legend className="text-sm font-medium text-fg">{t("apiKeys.permissions")}</legend>
				{MCP_KEY_SCOPES.map((scope) => <label key={scope.value} className="flex items-start gap-3 py-2 text-sm">
					<Checkbox checked={scopes.includes(scope.value)} disabled={busy} onChange={(event) => setScopes((current) => event.target.checked ? [...current, scope.value] : current.filter((item) => item !== scope.value))} />
					<span><strong className="text-fg">{t(scope.labelKey)}</strong><span className="block text-fg-muted">{t(scope.descriptionKey)}</span></span>
				</label>)}
			</fieldset>
			<fieldset className="space-y-2">
				<legend className="text-sm font-medium text-fg">{t("apiKeys.allowedMailboxes")}</legend>
				{mailboxes.length === 0 ? <p className="text-sm text-fg-muted">{t("apiKeys.noMailboxes")}</p> : mailboxes.map((mailbox) => <label key={mailbox.id} className="flex items-center gap-3 text-sm">
					<Checkbox checked={mailboxIds.includes(mailbox.id)} disabled={busy} onChange={(event) => setMailboxIds((current) => event.target.checked ? [...current, mailbox.id] : current.filter((id) => id !== mailbox.id))} />
					{mailbox.address}
				</label>)}
			</fieldset>
			{scopes.includes("mcp:request-send") && <label className="flex items-start gap-3 text-sm">
				<Checkbox checked={ownSends} disabled={busy} onChange={(event) => setOwnSends(event.target.checked)} />
				<span><strong className="text-fg">{t("apiKeys.ownSendApproval.label")}</strong><span className="block text-fg-muted">{t("apiKeys.ownSendApproval.description")}</span></span>
			</label>}
			<p className="text-sm text-fg-muted">{t("oauth.consent.keyNotice", { name: keyName })}</p>
			{error && <Alert tone="danger" role="alert">{error}</Alert>}
			<div className="flex flex-wrap gap-2">
				<Button type="button" disabled={busy || !canApprove} onClick={approve}>{busy ? t("oauth.consent.approving") : t("oauth.consent.approve")}</Button>
				<Button type="button" variant="outline" disabled={busy} onClick={() => void decide("deny")}>{t("oauth.consent.deny")}</Button>
			</div>
		</div>
		<StepUpDialog
			open={confirming}
			hasPassword={status?.passwordSet ?? false}
			hasPasskey={(status?.passkeys.length ?? 0) > 0}
			requireSecondFactor={status?.requireSecondFactor ?? false}
			totpEnabled={status?.totpEnabled ?? false}
			action={canApproveOwnSends ? "mcp_key.approve_own_sends" : "api_key.create"}
			onOpenChange={setConfirming}
			onAuthorized={(token) => decide("approve", token)}
		/>
	</AuthShell>;
}
