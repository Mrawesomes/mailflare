import { getEnv } from "@/lib/cloudflare";
import { oauthMetadata, oauthPreflight } from "@/lib/oauth/http";
import { oauthOrigin } from "@/lib/oauth/origin";
import { protectedResourceMetadata } from "@/lib/oauth/utils";

// RFC 9728 metadata for the MCP endpoint, at the root and at `/.well-known/oauth-protected-resource/mcp`.
export const dynamic = "force-dynamic";

export function GET(request: Request) {
	return oauthMetadata(protectedResourceMetadata(oauthOrigin(getEnv(), request)));
}

export const OPTIONS = oauthPreflight;
