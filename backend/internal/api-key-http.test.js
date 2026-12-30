// API keys end to end: the real Express app and models on a temporary SQLite
// database. nginx is replaced, nothing outside the temp folder is written.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";

const dir = mkdtempSync(join(tmpdir(), "fg-api-key-"));
for (const name of ["DB_MYSQL_HOST", "DB_POSTGRES_HOST"]) delete process.env[name];
process.env.NODE_CONFIG_DIR = dir;
process.env.DB_SQLITE_FILE = join(dir, "test.sqlite");
process.env.DATA_DIR = dir;
process.env.FG_CLOUDFLARE_CONFIG = join(dir, "cloudflare.json");
delete process.env.CLOUDFLARE_API_TOKEN;

const { default: db } = await import("../db.js");
const { default: app } = await import("../app.js");
const { migrateUp } = await import("../migrate.js");
const { getCompiledSchema } = await import("../schema/index.js");
const { default: internalAuditLog } = await import("./audit-log.js");
const { default: errs } = await import("../lib/error.js");
const { default: internalCertificate } = await import("./certificate.js");
const { default: cloudflareDns } = await import("./cloudflare-dns.js");
const { default: internalNginx } = await import("./nginx.js");
const { default: TokenModel } = await import("../models/token.js");
const { default: userModel } = await import("../models/user.js");
const { default: userPermissionModel } = await import("../models/user_permission.js");
const { default: proxyHostModel } = await import("../models/proxy_host.js");
const { default: accessListModel } = await import("../models/access_list.js");
const { default: apiKeyModel } = await import("../models/api_key.js");
const { default: auditLogModel } = await import("../models/audit-log.js");

const HOUR = 3600;
const now = () => Math.floor(Date.now() / 1000);
const TICKET = { visibility: "all", proxy_hosts: "manage", certificates: "manage", access_lists: "view" };

let server;
let base;
let admin;
let member;
let hostId;

const call = async (method, path, { token, ip = "10.10.10.111", body } = {}) => {
	const res = await fetch(`${base}${path}`, {
		method,
		headers: {
			"X-Forwarded-For": ip,
			...(token ? { Authorization: `Bearer ${token}` } : {}),
			...(body ? { "Content-Type": "application/json" } : {}),
		},
		body: body ? JSON.stringify(body) : undefined,
	});
	return { status: res.status, body: await res.json().catch(() => null) };
};

const createUser = async (name, roles, permissions) => {
	const user = await userModel
		.query()
		.insertAndFetch({ email: `${name}@example.com`, name, nickname: name, avatar: "", roles });
	await userPermissionModel.query().insert({ user_id: user.id, ...permissions });
	const { token } = await TokenModel().create({ iss: "api", attrs: { id: user.id }, scope: ["user"], expiresIn: "1h" });
	return { id: user.id, token };
};

// Creating is limited per address; the tests come from a new one each time
let creators = 0;
const createKey = async (owner, body) => {
	const ip = `198.51.100.${++creators}`;
	const res = await call("POST", "/api-keys", { token: owner.token, ip, body: { name: "test", permissions: TICKET, ...body } });
	assert.equal(res.status, 201, JSON.stringify(res.body));
	return res.body;
};

const insertHost = (domain, extra = {}) =>
	proxyHostModel.query().insertAndFetch({
		owner_user_id: admin.id,
		domain_names: [domain],
		forward_scheme: "http",
		forward_host: "10.0.0.9",
		forward_port: 8080,
		access_list_id: 0,
		certificate_id: 0,
		ssl_forced: false,
		caching_enabled: true,
		block_exploits: true,
		allow_websocket_upgrade: true,
		http2_support: false,
		hsts_enabled: false,
		hsts_subdomains: false,
		trust_forwarded_proto: false,
		advanced_config: "",
		enabled: true,
		locations: [],
		meta: {},
		...extra,
	});

before(async () => {
	internalNginx.configure = async (_model, _type, host) => ({ ...host.meta, nginx_online: true, nginx_err: null });
	internalNginx.deleteConfig = async () => true;
	internalNginx.reload = async () => true;
	internalNginx.test = async () => true;
	await migrateUp();
	await getCompiledSchema();
	const manage = {
		proxy_hosts: "manage",
		redirection_hosts: "manage",
		dead_hosts: "manage",
		streams: "manage",
		access_lists: "manage",
		certificates: "manage",
	};
	admin = await createUser("admin", ["admin"], { visibility: "all", ...manage });
	member = await createUser("member", [], { visibility: "user", ...manage, streams: "hidden", certificates: "view" });
	hostId = (await insertHost("app.example.com", { meta: { geo_filter: false, custom: "kept" } })).id;
	await new Promise((resolve) => {
		server = app.listen(0, "127.0.0.1", resolve);
	});
	base = `http://127.0.0.1:${server.address().port}/api`;
});

after(async () => {
	await new Promise((resolve) => server.close(resolve));
	await db().destroy();
	rmSync(dir, { recursive: true, force: true });
});

describe("managing API keys", () => {
	it("shows the key once and stores only its hash", async () => {
		const created = await createKey(admin, { name: "  once  " });
		assert.match(created.key, /^fgk_/);
		assert.equal(created.name, "once");

		const list = await call("GET", "/api-keys", { token: admin.token });
		assert.equal(list.status, 200);
		const listed = list.body.find((k) => k.id === created.id);
		assert.equal(listed.key, undefined);
		assert.equal(listed.key_hash, undefined);

		const row = await db()("api_key").where("id", created.id).first();
		const audit = await db()("audit_log").where("object_type", "api-key");
		assert.ok(audit.length > 0);
		for (const stored of [row, audit, list.body]) {
			assert.ok(!JSON.stringify(stored).includes(created.key));
		}
		assert.ok(!JSON.stringify([audit, list.body]).includes(row.key_hash));
	});

	it("refuses more rights than the owner has", async () => {
		const post = (permissions) =>
			call("POST", "/api-keys", { token: member.token, body: { name: "x", permissions } });
		assert.equal((await post({ streams: "view" })).status, 400);
		assert.equal((await post({ certificates: "manage" })).status, 400);
		assert.equal((await post({ visibility: "all", proxy_hosts: "view" })).status, 400);
		assert.equal((await post({ visibility: "user", proxy_hosts: "manage" })).status, 201);
	});

	it("refuses unusable input", async () => {
		const post = (body) =>
			call("POST", "/api-keys", { token: admin.token, body: { name: "x", permissions: TICKET, ...body } });
		assert.equal((await post({ name: "   " })).status, 400);
		assert.equal((await post({ expires_on: now() - 1 })).status, 400);
		assert.equal((await post({ expires_on: 99999999999 })).status, 400);
		assert.equal((await post({ allowed_ips: ["not-an-ip"] })).status, 400);
		assert.equal((await post({ permissions: { visibility: "all" } })).status, 400);
		assert.equal((await post({ permissions: { users: "manage" } })).status, 400);
		assert.equal((await post({ user_id: 1 })).status, 400);
	});

	it("accepts expiry dates only as far as every database can store them", async () => {
		const last = 2147483647;
		assert.equal((await createKey(admin, { expires_on: last })).expires_on, last);
		const res = await call("POST", "/api-keys", {
			token: admin.token,
			ip: "203.0.113.9",
			body: { name: "late", permissions: TICKET, expires_on: last + 1 },
		});
		assert.equal(res.status, 400);
	});

	it("shows users their own keys, admins all, and lets both revoke accordingly", async () => {
		const adminKey = await createKey(admin);
		const memberKey = await createKey(member, { permissions: { proxy_hosts: "view" } });
		const own = await call("GET", "/api-keys", { token: member.token });
		assert.ok(own.body.length > 0);
		assert.ok(own.body.every((k) => k.user_id === member.id));
		const all = await call("GET", "/api-keys", { token: admin.token });
		assert.equal(all.body.find((k) => k.id === memberKey.id).owner.email, "member@example.com");

		assert.equal((await call("DELETE", `/api-keys/${adminKey.id}`, { token: member.token })).status, 404);
		assert.equal((await call("GET", "/nginx/proxy-hosts", { token: adminKey.key })).status, 200);
		assert.equal((await call("DELETE", `/api-keys/${memberKey.id}`, { token: admin.token })).status, 200);
		assert.equal((await call("GET", "/nginx/proxy-hosts", { token: memberKey.key })).status, 401);
		assert.equal((await call("DELETE", `/api-keys/${memberKey.id}`, { token: admin.token })).status, 404);
	});

	it("creates and revokes together with the audit entry or not at all", async (t) => {
		const active = () => apiKeyModel.query().whereNull("revoked_on").resultSize();
		const { id } = await createKey(admin);
		const count = await active();
		t.mock.method(internalAuditLog, "add", async () => {
			throw new Error("audit log unavailable");
		});
		const body = { name: "x", permissions: TICKET };
		assert.equal((await call("POST", "/api-keys", { token: admin.token, body })).status, 500);
		assert.equal((await call("DELETE", `/api-keys/${id}`, { token: admin.token })).status, 500);
		assert.equal(await active(), count);
	});

	it("lists the rights that work now and marks keys of disabled owners", async () => {
		const temp = await createUser("temp2", [], { ...TICKET, redirection_hosts: "hidden", dead_hosts: "hidden", streams: "hidden" });
		const { id } = await createKey(temp);
		const listed = async () => (await call("GET", "/api-keys", { token: admin.token })).body.find((k) => k.id === id);
		assert.equal((await listed()).permissions.proxy_hosts, "manage");
		assert.equal((await listed()).owner_active, true);
		await userPermissionModel.query().where("user_id", temp.id).patch({ proxy_hosts: "view" });
		await userModel.query().where("id", temp.id).patch({ is_disabled: 1 });
		assert.equal((await listed()).permissions.proxy_hosts, "view");
		assert.equal((await listed()).owner_active, false);
	});

	it("limits the number of active keys per user", async () => {
		const owner = await createUser("many", [], { ...TICKET, redirection_hosts: "hidden", dead_hosts: "hidden", streams: "hidden" });
		const row = { user_id: owner.id, name: "n", key_prefix: "fgk_", permissions: TICKET, allowed_ips: [] };
		for (let i = 0; i < 49; i++) await apiKeyModel.query().insert({ ...row, key_hash: `many-${i}` });
		await createKey(owner);
		const res = await call("POST", "/api-keys", { token: owner.token, body: { name: "x", permissions: TICKET } });
		assert.equal(res.status, 400);
	});

	it("needs a login", async () => {
		assert.ok((await call("GET", "/api-keys")).status >= 400);
		assert.ok((await call("POST", "/api-keys", { body: { name: "x", permissions: TICKET } })).status >= 400);
	});
});

describe("using an API key", () => {
	it("gives exactly the chosen sections, also when the owner is an admin", async () => {
		const { key } = await createKey(admin);
		const get = (path) => call("GET", path, { token: key }).then((r) => r.status);
		assert.equal(await get("/nginx/proxy-hosts"), 200);
		assert.equal(await get("/nginx/certificates"), 200);
		assert.equal(await get("/nginx/access-lists"), 200);
		for (const section of ["redirection-hosts", "dead-hosts", "streams"]) {
			assert.equal(await get(`/nginx/${section}`), 403, section);
		}
		const write = await call("POST", "/nginx/access-lists", {
			token: key,
			body: { name: "x", items: [], clients: [] },
		});
		assert.equal(write.status, 403);
	});

	it("never reaches anything outside the sections", async () => {
		const { key, id } = await createKey(admin);
		for (const [method, path] of [
			["GET", "/users"],
			["GET", "/users/me"],
			["PUT", "/users/me"],
			["PUT", `/users/${admin.id}/auth`],
			["POST", `/users/${admin.id}/login`],
			["GET", "/api-keys"],
			["POST", "/api-keys"],
			["DELETE", `/api-keys/${id}`],
			["GET", "/audit-log"],
			["GET", "/settings"],
			["GET", "/reports/hosts"],
			["GET", "/agents"],
			["GET", "/wireguard"],
			["GET", "/site-isolation"],
			["GET", "/cloudflare"],
			["GET", "/version/check"],
		]) {
			const body = method === "GET" || method === "DELETE" ? undefined : { name: "x" };
			assert.equal((await call(method, path, { token: key, body })).status, 403, `${method} ${path}`);
		}
	});

	it("is not exchanged for a session token", async () => {
		const { key, id } = await createKey(admin);
		const res = await call("GET", "/tokens", { token: key });
		assert.equal(res.status, 200);
		assert.equal(res.body.token, undefined);
		assert.equal(res.body.api_key.id, id);
		assert.equal(res.body.api_key.permissions.streams, "hidden");
	});

	it("may not set raw nginx configuration, even for an admin", async () => {
		const { key } = await createKey(admin);
		const res = await call("PUT", `/nginx/proxy-hosts/${hostId}`, {
			token: key,
			body: { advanced_config: "return 200;" },
		});
		assert.equal(res.status, 403);
	});

	it("follows the owner: fewer rights, disabled, deleted", async () => {
		const temp = await createUser("temp", [], { ...TICKET, redirection_hosts: "hidden", dead_hosts: "hidden", streams: "hidden" });
		const { key } = await createKey(temp);
		const status = () => call("GET", "/nginx/proxy-hosts", { token: key }).then((r) => r.status);
		assert.equal(await status(), 200);
		await userPermissionModel.query().where("user_id", temp.id).patch({ proxy_hosts: "hidden" });
		assert.equal(await status(), 403);
		await userPermissionModel.query().where("user_id", temp.id).patch({ proxy_hosts: "manage" });
		await userModel.query().where("id", temp.id).patch({ is_disabled: 1 });
		assert.equal(await status(), 401);
		await userModel.query().where("id", temp.id).patch({ is_disabled: 0, is_deleted: 1 });
		assert.equal(await status(), 401);
	});

	it("limits the visibility to own objects", async () => {
		const { key } = await createKey(member, { permissions: { visibility: "user", proxy_hosts: "manage" } });
		assert.equal((await call("GET", "/nginx/proxy-hosts", { token: key })).body.length, 0);
		assert.equal((await call("GET", `/nginx/proxy-hosts/${hostId}`, { token: key })).status, 404);
	});

	it("checks the address binding against the client address", async () => {
		const { key, id } = await createKey(admin, { allowed_ips: ["10.10.10.111"] });
		assert.equal((await call("GET", "/nginx/proxy-hosts", { token: key })).status, 200);
		assert.equal((await call("GET", "/nginx/proxy-hosts", { token: key, ip: "10.10.10.112" })).status, 401);
		// A forged first hop does not help: the last address is the one nginx saw
		assert.equal((await call("GET", "/nginx/proxy-hosts", { token: key, ip: "10.10.10.111, 10.10.10.112" })).status, 401);
		const row = await apiKeyModel.query().findById(id);
		assert.equal(row.last_used_ip, "10.10.10.111");
	});

	it("never uses the owner's administrator rights for Cloudflare", async () => {
		const access = (apiKey) => ({ apiKey, token: { getUserId: () => admin.id } });
		assert.equal((await cloudflareDns.resolveActor(access(null))).isAdmin, true);
		assert.deepEqual(await cloudflareDns.resolveActor(access({ id: 1 })), { userId: admin.id, isAdmin: false });

		const { key } = await createKey(admin);
		const dns = { enabled: true, proxied: false, status: "synced", error: null, records: { "dns.example.com|A": { id: "a".repeat(32), zone: "example.com" } } };
		const host = await insertHost("dns.example.com", { meta: { cloudflare_dns: dns } });
		const put = (body) => call("PUT", `/nginx/proxy-hosts/${host.id}`, { token: key, body });
		const stored = async () => (await proxyHostModel.query().findById(host.id)).meta;

		// Nothing about DNS changes: the records are still right
		assert.equal((await put({ forward_port: 9091 })).status, 200);
		assert.deepEqual((await stored()).cloudflare_dns, dns);
		assert.equal((await put({ meta: { geo_filter: true, cloudflare_dns: { enabled: true, proxied: false } } })).status, 200);
		assert.equal((await stored()).geo_filter, true);
		assert.equal((await stored()).cloudflare_dns.status, "synced");

		// New names would need the token: a visible error, no silent success
		assert.equal((await put({ domain_names: ["other.example.com"] })).status, 200);
		assert.equal((await stored()).cloudflare_dns.status, "error");

		const cert = await call("POST", "/nginx/certificates", {
			token: key,
			body: { provider: "letsencrypt", domain_names: ["*.example.com"], meta: { dns_challenge: true } },
		});
		assert.equal(cert.status, 400);
	});

	it("answers 500, not 401, when the key cannot be checked", async (t) => {
		const { key } = await createKey(admin);
		t.mock.method(userModel, "findActive", async () => {
			throw new Error("database is down");
		});
		assert.equal((await call("GET", "/nginx/proxy-hosts", { token: key })).status, 500);
	});

	it("says why a path is closed", async () => {
		const { key } = await createKey(admin);
		assert.match((await call("GET", "/users", { token: key })).body.error.message, /API keys/);
	});

	it("writes the last use at most once a minute per address", async () => {
		const { key, id } = await createKey(admin);
		const use = async (ip) => {
			await call("GET", "/nginx/proxy-hosts", { token: key, ip });
			return apiKeyModel.query().findById(id);
		};
		await use("192.0.2.7");
		await apiKeyModel.query().where("id", id).patch({ last_used_on: now() - 30 });
		assert.ok(now() - (await use("192.0.2.7")).last_used_on >= 30);
		assert.ok(now() - (await use("192.0.2.8")).last_used_on < 10);
		await apiKeyModel.query().where("id", id).patch({ last_used_on: now() - 61 });
		assert.ok(now() - (await use("192.0.2.8")).last_used_on < 10);
	});

	it("records time and address of the last use", async () => {
		const { key, id } = await createKey(admin);
		assert.equal((await apiKeyModel.query().findById(id)).last_used_on, null);
		await call("GET", "/nginx/proxy-hosts", { token: key, ip: "192.0.2.7" });
		const row = await apiKeyModel.query().findById(id);
		assert.equal(row.last_used_ip, "192.0.2.7");
		assert.ok(now() - row.last_used_on < 10);
	});

	it("stops at the expiry date and rejects unknown keys", async () => {
		const { key, id } = await createKey(admin, { expires_on: now() + HOUR });
		assert.equal((await call("GET", "/nginx/proxy-hosts", { token: key })).status, 200);
		await apiKeyModel.query().where("id", id).patch({ expires_on: now() });
		assert.equal((await call("GET", "/nginx/proxy-hosts", { token: key })).status, 401);
		assert.equal((await call("GET", "/nginx/proxy-hosts", { token: `fgk_${"A".repeat(43)}` })).status, 401);
	});

	it("names the key in the audit log of its changes", async () => {
		const { key, id } = await createKey(admin, { name: "audited" });
		const res = await call("PUT", `/nginx/proxy-hosts/${hostId}`, { token: key, body: { forward_port: 8081 } });
		assert.equal(res.status, 200, JSON.stringify(res.body));
		const entry = await auditLogModel.query().where("object_type", "proxy-host").orderBy("id", "DESC").first();
		assert.deepEqual(entry.meta.api_key, { id, name: "audited" });
		assert.equal(entry.user_id, admin.id);
	});
});

describe("PUT /nginx/proxy-hosts (contract for API clients)", () => {
	it("changes only the fields that are sent", async () => {
		const { key } = await createKey(admin);
		const list = await accessListModel.query().insertAndFetch({ name: "al", owner_user_id: admin.id, meta: {} });
		const host = await insertHost("partial.example.com", {
			access_list_id: list.id,
			advanced_config: "client_max_body_size 5m;",
			meta: { geo_filter: true, custom: "kept" },
		});
		const before = await proxyHostModel.query().findById(host.id);
		const res = await call("PUT", `/nginx/proxy-hosts/${host.id}`, { token: key, body: { forward_port: 9090 } });
		assert.equal(res.status, 200, JSON.stringify(res.body));
		const after = await proxyHostModel.query().findById(host.id);
		const strip = ({ modified_on, forward_port, ...rest }) => JSON.parse(JSON.stringify(rest));
		assert.equal(after.forward_port, 9090);
		assert.deepEqual(strip(after), strip(before));
	});

	it("stores the country filter as meta.geo_filter and replaces meta as a whole", async () => {
		const { key } = await createKey(admin);
		const res = await call("PUT", `/nginx/proxy-hosts/${hostId}`, { token: key, body: { meta: { geo_filter: true } } });
		assert.equal(res.status, 200, JSON.stringify(res.body));
		const row = await proxyHostModel.query().findById(hostId);
		assert.equal(row.meta.geo_filter, true);
		assert.equal(row.meta.custom, undefined);
	});

	it("keeps the Cloudflare DNS block when meta comes without it, and switches it off with enabled: false", async (t) => {
		const records = { "dns.example.com|A": { id: "a".repeat(32), zone: "example.com" } };
		const block = { enabled: true, proxied: false, status: "synced", records };
		const host = await insertHost("dns.example.com", { meta: { cloudflare_dns: block } });
		const { key } = await createKey(admin);
		const synced = [];
		t.mock.method(cloudflareDns, "syncProxyHost", async (row) => {
			synced.push(row.meta.cloudflare_dns);
			return row;
		});
		const put = async (meta) => {
			const res = await call("PUT", `/nginx/proxy-hosts/${host.id}`, { token: key, body: { meta } });
			assert.equal(res.status, 200, JSON.stringify(res.body));
			return (await proxyHostModel.query().findById(host.id)).meta;
		};
		for (const meta of [{ geo_filter: true }, { geo_filter: true, cloudflare_dns: null }]) {
			const saved = await put(meta);
			assert.equal(saved.geo_filter, true);
			assert.deepEqual(saved.cloudflare_dns, block);
		}
		const off = await put({ cloudflare_dns: { enabled: false } });
		assert.equal(off.cloudflare_dns.enabled, false);
		// the sync still knows the records it has to remove
		assert.deepEqual(synced.at(-1).records, records);
	});

	for (const [path, extra] of [
		["redirection-hosts", { forward_scheme: "https", forward_http_code: 301, forward_domain_name: "x.example.com" }],
		["dead-hosts", {}],
	]) {
		it(`${path}: the domain is free again after a failed certificate`, async (t) => {
			const mock = t.mock.method(internalCertificate, "createQuickCertificate", async () => {
				throw new errs.ValidationError("no certificate");
			});
			const body = { domain_names: [`retry-${path}.example.com`], certificate_id: "new", meta: {}, ...extra };
			const failed = await call("POST", `/nginx/${path}`, { token: admin.token, body });
			assert.equal(failed.status, 400);
			assert.equal(failed.body.error.message, "no certificate");
			assert.deepEqual((await call("GET", `/nginx/${path}`, { token: admin.token })).body, []);
			mock.mock.restore();
			const retry = await call("POST", `/nginx/${path}`, { token: admin.token, body: { ...body, certificate_id: 0 } });
			assert.equal(retry.status, 201, JSON.stringify(retry.body));
		});
	}

	it("removes the Cloudflare records of a disabled host when DNS is switched off", async (t) => {
		const records = { "off.example.com|A": { id: "b".repeat(32), zone: "example.com" } };
		const host = await insertHost("off.example.com", {
			enabled: false,
			meta: { cloudflare_dns: { enabled: true, status: "synced", records } },
		});
		const sync = t.mock.method(cloudflareDns, "syncProxyHost", async (row) => row);
		const put = (meta) => call("PUT", `/nginx/proxy-hosts/${host.id}`, { token: admin.token, body: { meta } });
		assert.equal((await put({ cloudflare_dns: { enabled: true } })).status, 200);
		assert.equal(sync.mock.callCount(), 0);
		assert.equal((await put({ cloudflare_dns: { enabled: false } })).status, 200);
		assert.deepEqual(sync.mock.calls[0].arguments[0].meta.cloudflare_dns.records, records);
	});

	for (const [path, extra] of [
		["proxy-hosts", { forward_scheme: "http", forward_host: "10.0.0.9", forward_port: 80 }],
		["redirection-hosts", { forward_scheme: "https", forward_http_code: 301, forward_domain_name: "x.example.com" }],
		["dead-hosts", {}],
	]) {
		it(`${path}: no other change is accepted while the first certificate is being requested`, async (t) => {
			let fail;
			const started = new Promise((resolve) => {
				t.mock.method(internalCertificate, "createQuickCertificate", () => {
					resolve();
					return new Promise((_resolve, reject) => {
						fail = () => reject(new errs.ValidationError("no certificate"));
					});
				});
			});
			const domain = `pending-${path}.example.com`;
			const creating = call("POST", `/nginx/${path}`, {
				token: admin.token,
				body: { domain_names: [domain], certificate_id: "new", meta: {}, ...extra },
			});
			await started;
			const find = async () =>
				(await call("GET", `/nginx/${path}`, { token: admin.token })).body.find((h) => h.domain_names[0] === domain);
			const url = `/nginx/${path}/${(await find()).id}`;
			for (const [method, target, body] of [
				["PUT", url, { certificate_id: 0 }],
				["POST", `${url}/disable`],
				["POST", `${url}/enable`],
				["DELETE", url],
			]) {
				const res = await call(method, target, { token: admin.token, body });
				assert.equal(res.status, 400, `${method} ${target}`);
				assert.match(res.body.error.message, /being requested/);
			}
			fail();
			assert.equal((await creating).status, 400);
			assert.equal(await find(), undefined);
		});
	}
});
