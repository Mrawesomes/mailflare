import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import test, { after } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const outDir = mkdtempSync(join(root, "tests", ".tmp-oauth-"));
after(() => rmSync(outDir, { recursive: true, force: true }));
await build({
	entryPoints: [join(root, "src/lib/oauth/utils.ts")],
	outfile: join(outDir, "utils.mjs"),
	bundle: true,
	platform: "node",
	format: "esm",
	alias: { "@": join(root, "src") },
	logLevel: "silent",
});
const oauth = await import(pathToFileURL(join(outDir, "utils.mjs")).href);

const origin = "https://mail.example.com";
const client = { id: "mcpc_1", redirectUris: ["https://claude.ai/api/mcp/auth_callback"] };
const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const request = (overrides = {}) => ({ response_type: "code", client_id: "mcpc_1", redirect_uri: client.redirectUris[0], code_challenge: challenge, code_challenge_method: "S256", state: "abc", ...overrides });

test("metadata points clients at this server's endpoints", () => {
	const resource = oauth.protectedResourceMetadata(origin);
	assert.equal(resource.resource, `${origin}/mcp`);
	assert.deepEqual(resource.authorization_servers, [origin]);
	const server = oauth.authorizationServerMetadata(origin);
	assert.equal(server.issuer, origin);
	assert.equal(server.authorization_endpoint, `${origin}/oauth/authorize`);
	assert.equal(server.token_endpoint, `${origin}/api/oauth/token`);
	assert.equal(server.registration_endpoint, `${origin}/api/oauth/register`);
	assert.deepEqual(server.code_challenge_methods_supported, ["S256"]);
	assert.deepEqual(server.grant_types_supported, ["authorization_code"]);
	assert.equal(oauth.mcpChallenge(origin), `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"`);
});

test("admin scopes are never offered and unknown scopes fall back to the defaults", () => {
	assert.deepEqual(oauth.parseRequestedScopes("mcp:read mcp:admin offline_access"), ["mcp:read"]);
	assert.deepEqual(oauth.parseRequestedScopes(""), ["mcp:read", "mcp:draft", "mcp:request-send"]);
});

test("registration accepts https and loopback redirects only", () => {
	assert.equal(oauth.validateClientRegistration({ client_name: "Claude", redirect_uris: ["https://claude.ai/api/mcp/auth_callback"] }).ok, true);
	assert.equal(oauth.validateClientRegistration({ redirect_uris: ["http://127.0.0.1:33418/callback"] }).ok, true);
	for (const uri of ["http://evil.example/cb", "https://a.example/cb#frag", "https://user:pw@a.example/cb", "javascript:alert(1)"]) {
		assert.equal(oauth.validateClientRegistration({ redirect_uris: [uri] }).ok, false, uri);
	}
	assert.equal(oauth.validateClientRegistration({ redirect_uris: [] }).ok, false);
	assert.equal(oauth.validateClientRegistration({ redirect_uris: ["https://a.example/cb"], grant_types: ["client_credentials"] }).ok, false);
	const named = oauth.validateClientRegistration({ client_name: "  Claude\u0000‮  Duet ", redirect_uris: ["https://a.example/cb"] });
	assert.equal(named.client.name, "Claude Duet");
	assert.equal(oauth.validateClientRegistration({ redirect_uris: ["https://a.example/cb"] }).client.name, "MCP client");
});

test("PKCE S256 matches the RFC 7636 example and rejects anything else", async () => {
	assert.equal(await oauth.s256(verifier), challenge);
	assert.equal(await oauth.verifyPkce(verifier, challenge), true);
	assert.equal(await oauth.verifyPkce(`${verifier.slice(0, -1)}Y`, challenge), false);
	assert.equal(await oauth.verifyPkce("short", challenge), false);
	assert.equal(await oauth.verifyPkce(undefined, challenge), false);
});

test("a request with an unknown client or redirect is shown, never redirected", () => {
	assert.deepEqual(oauth.checkAuthorizationRequest(request(), null, origin), { ok: false });
	assert.deepEqual(oauth.checkAuthorizationRequest(request({ client_id: "mcpc_2" }), client, origin), { ok: false });
	assert.deepEqual(oauth.checkAuthorizationRequest(request({ redirect_uri: "https://evil.example/cb" }), client, origin), { ok: false });
});

test("other request problems go back to the client with state and issuer", () => {
	const missingPkce = oauth.checkAuthorizationRequest(request({ code_challenge_method: "plain" }), client, origin);
	assert.equal(missingPkce.ok, false);
	const url = new URL(missingPkce.redirect);
	assert.equal(url.origin + url.pathname, client.redirectUris[0]);
	assert.equal(url.searchParams.get("error"), "invalid_request");
	assert.equal(url.searchParams.get("state"), "abc");
	assert.equal(url.searchParams.get("iss"), origin);
	assert.equal(new URL(oauth.checkAuthorizationRequest(request({ response_type: "token" }), client, origin).redirect).searchParams.get("error"), "unsupported_response_type");
	assert.equal(new URL(oauth.checkAuthorizationRequest(request({ resource: "https://other.example/mcp" }), client, origin).redirect).searchParams.get("error"), "invalid_target");
});

test("a valid request is accepted, with or without the resource indicator", () => {
	const plain = oauth.checkAuthorizationRequest(request({ scope: "mcp:read mcp:draft" }), client, origin);
	assert.equal(plain.ok, true);
	assert.deepEqual(plain.request.scopes, ["mcp:read", "mcp:draft"]);
	assert.equal(oauth.checkAuthorizationRequest(request({ resource: `${origin}/mcp` }), client, origin).ok, true);
	assert.equal(oauth.checkAuthorizationRequest(request({ resource: `${origin}/mcp/` }), client, origin).ok, true);
	// A client with one registered URI may leave redirect_uri out.
	assert.equal(oauth.checkAuthorizationRequest(request({ redirect_uri: undefined }), client, origin).request.redirectUri, client.redirectUris[0]);
});

test("loopback redirects may change port but nothing else", () => {
	assert.equal(oauth.redirectUriMatches("http://127.0.0.1/callback", "http://127.0.0.1:51234/callback"), true);
	assert.equal(oauth.redirectUriMatches("http://127.0.0.1/callback", "http://127.0.0.1:51234/other"), false);
	assert.equal(oauth.redirectUriMatches("http://127.0.0.1/callback", "http://localhost:51234/callback"), false);
	assert.equal(oauth.redirectUriMatches("https://a.example/cb", "https://a.example/cb?x=1"), false);
});

test("login only resumes on the consent screen", () => {
	assert.equal(oauth.isOAuthResumePath("/oauth/authorize?client_id=mcpc_1"), true);
	for (const value of ["/", "/settings", "//evil.example/oauth/authorize?x", "https://evil.example/oauth/authorize?x", "/oauth/authorize", "/oauth/authorize?\\evil", undefined]) {
		assert.equal(oauth.isOAuthResumePath(value), false, String(value));
	}
});
