import { getLandingPath } from "@/lib/apps/landing";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { AuthGuard } from "@/components/auth/auth-guard";
import { hasAdminAccount } from "@/lib/auth/setup";
import { getUserFromSession, SESSION_COOKIE } from "@/lib/auth/session";
import { getEnv } from "@/lib/cloudflare";
import { isOAuthResumePath } from "@/lib/oauth/utils";
import { authPageMetadata } from "../auth-metadata";
import { LoginClient } from "./login-client";

export const dynamic = "force-dynamic";

export const generateMetadata = () => authPageMetadata("auth.signIn");

export default async function LoginPage({ searchParams }: { searchParams: Promise<{ add?: string; next?: string }> }) {
	const query = await searchParams;
	const adding = query.add === "1";
	// Only an MCP sign-in may ask to come back here after login; any other address is ignored.
	const next = typeof query.next === "string" && isOAuthResumePath(query.next) ? query.next : undefined;
	const env = getEnv();
	if (!(await hasAdminAccount(env))) redirect("/setup");
	const cookieStore = await cookies();
	const user = await getUserFromSession(env, cookieStore.get(SESSION_COOKIE)?.value);
	if (user && !user.disabled && !adding) redirect(next ?? await getLandingPath(env, user));

	return (
		<AuthGuard mode="public" allowAuthenticated={adding}>
			<LoginClient adding={adding} next={next} />
		</AuthGuard>
	);
}
