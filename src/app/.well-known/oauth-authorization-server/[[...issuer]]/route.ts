import { getEnv } from "@/lib/cloudflare";
import { oauthMetadata, oauthPreflight } from "@/lib/oauth/http";
import { oauthOrigin } from "@/lib/oauth/origin";
import { authorizationServerMetadata } from "@/lib/oauth/utils";

// RFC 8414 metadata for MCP sign-in. Some clients append the resource path, so any suffix answers the same.
export const dynamic = "force-dynamic";

export function GET(request: Request) {
	return oauthMetadata(authorizationServerMetadata(oauthOrigin(getEnv(), request)));
}

export const OPTIONS = oauthPreflight;
