import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { AlertCircle } from "@/components/icons";
import { Card, CardDescription, CardHeader, CardTitle } from "@/design-system";
import { getDb } from "@/db";
import { getCurrentUser } from "@/lib/auth/cookies";
import { getEnv } from "@/lib/cloudflare";
import { getServerTranslator } from "@/lib/i18n/server";
import { listAccessibleMailboxes } from "@/lib/mailboxes/access";
import { oauthOriginFromHeaders } from "@/lib/oauth/origin";
import { getOAuthClient } from "@/lib/oauth/store";
import { checkAuthorizationRequest, clientDisplayName } from "@/lib/oauth/utils";
import { ConsentClient } from "./consent-client";

export const dynamic = "force-dynamic";

/** Only the parameters of the authorization request travel on to the consent decision. */
const REQUEST_PARAMS = ["response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "resource"] as const;

/**
 * The authorization endpoint of MCP sign-in (`authorization_endpoint` in the server metadata). It checks the
 * request, asks the user to sign in if needed, then shows the consent screen.
 */
export default async function OAuthAuthorizePage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
	const query = await searchParams;
	const params: Record<string, string> = {};
	for (const name of REQUEST_PARAMS) {
		const value = query[name];
		if (typeof value === "string") params[name] = value;
	}
	const env = getEnv();
	const t = await getServerTranslator();
	const origin = oauthOriginFromHeaders(env, await headers());
	const client = await getOAuthClient(env, params.client_id);
	const checked = origin ? checkAuthorizationRequest(params, client, origin) : null;
	if (!client || !checked?.ok) {
		if (checked && !checked.ok && checked.redirect) redirect(checked.redirect);
		return <main className="mx-auto flex min-h-dvh max-w-md items-center px-4">
			<Card className="w-full">
				<CardHeader>
					<CardTitle className="flex items-center gap-2"><AlertCircle className="h-5 w-5" />{t("oauth.consent.invalidTitle")}</CardTitle>
					<CardDescription>{t("oauth.consent.invalidDescription")}</CardDescription>
				</CardHeader>
			</Card>
		</main>;
	}

	const user = await getCurrentUser(env).catch(() => null);
	if (!user || user.disabled) {
		const resume = `/oauth/authorize?${new URLSearchParams(params).toString()}`;
		redirect(`/login?next=${encodeURIComponent(resume)}`);
	}
	const mailboxes = (await listAccessibleMailboxes(getDb(env), user)).map((mailbox) => ({ id: mailbox.id, address: `${mailbox.localPart}@${mailbox.hostname}` }));
	return <ConsentClient
		clientName={client.name}
		keyName={clientDisplayName(client.name)}
		returnHost={new URL(checked.request.redirectUri).host}
		email={user.email}
		request={params}
		requestedScopes={checked.request.scopes}
		mailboxes={mailboxes}
	/>;
}
