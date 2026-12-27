// API keys: rules of lib/api-key.js and the guard, without a database.
// The HTTP behaviour against a real database is covered by api-key-http.test.js.
import assert from "node:assert/strict";
import { describe, it } from "node:test";

const {
	generateApiKey,
	hashApiKey,
	intersectPermissions,
	ipAllowed,
	isValidNetwork,
	isWellFormedApiKey,
	ownerPermissions,
	pathAllowedForApiKey,
	SECTIONS,
} = await import("../lib/api-key.js");

const all = (level, visibility = "all") => ({
	visibility,
	proxy_hosts: level,
	redirection_hosts: level,
	dead_hosts: level,
	streams: level,
	access_lists: level,
	certificates: level,
});

describe("API key format", () => {
	it("creates distinct, well-formed keys and a stable hash without the key in it", () => {
		const a = generateApiKey();
		const b = generateApiKey();
		assert.notEqual(a, b);
		assert.ok(isWellFormedApiKey(a));
		assert.match(hashApiKey(a), /^[0-9a-f]{64}$/);
		assert.equal(hashApiKey(a), hashApiKey(a));
		assert.notEqual(hashApiKey(a), hashApiKey(b));
	});

	it("refuses malformed keys", () => {
		for (const bad of ["fgk_", "fgk_short", `${generateApiKey()}x`, "eyJhbGciOi", null, undefined, {}]) {
			assert.equal(isWellFormedApiKey(bad), false);
		}
	});
});

describe("API key permissions", () => {
	it("knows the same sections as the user permissions of the API schema", async () => {
		const { default: schema } = await import("../schema/components/permission-object.json", { with: { type: "json" } });
		assert.deepEqual([...SECTIONS, "visibility"].sort(), Object.keys(schema.properties).sort());
	});

	it("takes the weaker side of every section and of the visibility", () => {
		const result = intersectPermissions(
			{ ...all("view", "user"), certificates: "manage", streams: "hidden" },
			{ ...all("manage"), certificates: "view" },
		);
		assert.deepEqual(result, { ...all("view", "user"), certificates: "view", streams: "hidden" });
	});

	it("counts missing or unknown values as no access", () => {
		assert.deepEqual(intersectPermissions(all("manage"), {}), all("hidden", "user"));
		assert.deepEqual(intersectPermissions(null, all("manage")), all("hidden", "user"));
		assert.equal(intersectPermissions(all("manage"), { proxy_hosts: "root" }).proxy_hosts, "hidden");
	});

	it("reads the owner's limits from role and permission row", () => {
		assert.deepEqual(ownerPermissions({ roles: ["admin"], permissions: all("hidden") }), all("manage"));
		assert.deepEqual(ownerPermissions({ roles: [], permissions: all("view", "user") }), all("view", "user"));
		assert.deepEqual(ownerPermissions({ roles: [] }), all("hidden", "user"));
	});
});

describe("API key IP binding", () => {
	it("allows everything without entries and matches addresses, networks and mapped IPv4", () => {
		assert.equal(ipAllowed([], "203.0.113.9"), true);
		assert.equal(ipAllowed(["10.10.10.111"], "10.10.10.111"), true);
		assert.equal(ipAllowed(["10.10.10.111"], "::ffff:10.10.10.111"), true);
		assert.equal(ipAllowed(["10.10.10.111"], "10.10.10.112"), false);
		assert.equal(ipAllowed(["10.10.10.0/24"], "10.10.10.7"), true);
		assert.equal(ipAllowed(["10.10.10.0/24"], "10.10.11.7"), false);
		assert.equal(ipAllowed(["2001:db8::/32"], "2001:db8::1"), true);
		assert.equal(ipAllowed(["2001:db8::/32"], "10.0.0.1"), false);
	});

	it("refuses when list or address cannot be read", () => {
		assert.equal(ipAllowed(null, "10.0.0.1"), false);
		assert.equal(ipAllowed(["nonsense"], "10.0.0.1"), false);
		assert.equal(ipAllowed(["10.0.0.1"], undefined), false);
		assert.equal(ipAllowed(["10.0.0.1"], ""), false);
	});

	it("validates entries", () => {
		for (const ok of ["10.0.0.1", "10.0.0.0/8", "::1", "2001:db8::/64"]) assert.equal(isValidNetwork(ok), true, ok);
		for (const bad of ["", "10.0.0", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/8/8", "host.tld", "fe80::1%eth0", "::ffff:10.0.0.5", 5]) {
			assert.equal(isValidNetwork(bad), false, String(bad));
		}
	});
});

describe("API key paths", () => {
	it("reaches the six sections and its own description only", () => {
		for (const p of ["/nginx/proxy-hosts", "/api/nginx/certificates/5/renew", "/nginx/access-lists/", "/tokens", "/", "/api"]) {
			assert.equal(pathAllowedForApiKey("GET", p), true, p);
		}
		for (const p of [
			"/api-keys",
			"/api/api-keys/1",
			"/users/me",
			"/settings",
			"/audit-log",
			"/reports/hosts",
			"/wireguard",
			"/agents",
			"/agent/config",
			"/security/fail2ban",
			"/site-isolation",
			"/cloudflare",
			"/oidc/settings",
			"/version/update",
			"/tokens/2fa",
			"/nginx/proxy-hosts-export",
			"/nginx",
			"//nginx/proxy-hosts",
		]) {
			assert.equal(pathAllowedForApiKey("GET", p), false, p);
		}
		assert.equal(pathAllowedForApiKey("POST", "/tokens"), false);
	});
});
