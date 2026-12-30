// New proxy hosts with "new certificate": Cloudflare DNS first, then the certificate, the DNS challenge can use the
// token from Settings -> Cloudflare, failures leave no half-created host, certbot errors are 400 with a readable
// message, and certificate_id 0 is accepted after the schema's type coercion.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, beforeEach, describe, it } from "node:test";
import Ajv from "ajv/dist/2020.js";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fg-cert-auto-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

process.env.NPM_LETSENCRYPT_ROOT = path.join(tmp, "le");
process.env.NPM_CERTBOT_CONFIG_DIR = path.join(tmp, "etc-le");
process.env.DATA_DIR = tmp;
process.env.FG_CLOUDFLARE_CONFIG = path.join(tmp, "cloudflare.json");
delete process.env.CLOUDFLARE_API_TOKEN;

const { default: errs } = await import("../lib/error.js");
const { default: utils } = await import("../lib/utils.js");
const certificateModule = await import("./certificate.js");
const {
	default: internalCertificate,
	certbotFailure,
	cloudflareTokenIn,
	dnsCredentialsFor,
	removeStaleCredentialsFiles,
	CLOUDFLARE_SETTINGS_SOURCE,
} = certificateModule;
const { default: certificateModel } = await import("../models/certificate.js");
const { default: userModel } = await import("../models/user.js");
const { default: proxyHostModel } = await import("../models/proxy_host.js");
const { default: redirectionHostModel } = await import("../models/redirection_host.js");
const { default: deadHostModel } = await import("../models/dead_host.js");
const { default: internalNginx } = await import("./nginx.js");
const { default: internalAuditLog } = await import("./audit-log.js");
const { default: internalHost } = await import("./host.js");
const { default: internalProxyHost } = await import("./proxy-host.js");
const { default: internalRedirectionHost } = await import("./redirection-host.js");
const { default: internalDeadHost } = await import("./dead-host.js");
const { default: cloudflareDns } = await import("./cloudflare-dns.js");
const commonSchema = JSON.parse(fs.readFileSync(new URL("../schema/common.json", import.meta.url), "utf8"));

const SETTINGS_TOKEN = "cfut_settingsTokenForTests_0123456789abcdefABCDEF";
const writeSettings = (settings) => fs.writeFileSync(process.env.FG_CLOUDFLARE_CONFIG, JSON.stringify(settings));
const admin = { userId: 1, isAdmin: true };
const user = { userId: 2, isAdmin: false };
const access = { can: async () => true, token: { getUserId: () => 1 } };

beforeEach(() => writeSettings({ api_token: SETTINGS_TOKEN }));

/** certificate create() with the DNS challenge, certbot mocked; returns the inserted row data. */
const createDnsCert = async (t, meta, actor = admin) => {
	let inserted;
	t.mock.method(certificateModel, "query", () => ({
		insertAndFetch: async (data) => {
			inserted = structuredClone(data);
			return { id: 21, ...data };
		},
		deleteById: async () => {},
		patchAndFetchById: async (id, patch) => ({ id, meta: inserted.meta, ...patch }),
	}));
	const userQb = {
		where: () => userQb,
		andWhere: () => userQb,
		first: async () => ({ id: 1, email: "a@example.com" }),
	};
	t.mock.method(userModel, "query", () => userQb);
	t.mock.method(cloudflareDns, "resolveActor", async () => actor);
	const request = t.mock.method(internalCertificate, "requestLetsEncryptSslWithDnsChallenge", async () => {});
	t.mock.method(internalCertificate, "getCertificateInfoFromFile", async () => ({ dates: { to: 1797000000 } }));
	t.mock.method(internalCertificate, "addCreatedAuditLog", async () => {});
	await internalCertificate.create(access, { provider: "letsencrypt", domain_names: ["a.example.com"], meta });
	return { inserted, request };
};

describe("certificate_id 0 after the schema's type coercion", () => {
	it("the API schema turns 0 into the string '0' (coerceTypes + anyOf integer|'new')", () => {
		const ajv = new Ajv({ allErrors: true, allowUnionTypes: true, strict: false, coerceTypes: true });
		const validate = ajv.compile({
			type: "object",
			properties: { certificate_id: commonSchema.properties.certificate_id },
		});
		const body = { certificate_id: 0 };
		assert.equal(validate(body), true);
		// this is what host.js used to reject with "Invalid certificate"
		assert.equal(body.certificate_id, "0");
	});

	it("normalizeCertificateId maps '0', null, '' and false to 0 and numeric strings to numbers", () => {
		for (const v of [0, "0", null, "", false]) assert.equal(internalHost.normalizeCertificateId(v), 0);
		assert.equal(internalHost.normalizeCertificateId("137"), 137);
		assert.equal(internalHost.normalizeCertificateId("new"), "new");
		assert.equal(internalHost.normalizeCertificateId(undefined), undefined);
	});

	it("assertCertificateAccess accepts '0' and still rejects garbage", async () => {
		await internalHost.assertCertificateAccess(access, "0");
		await internalHost.assertCertificateAccess(access, null);
		await assert.rejects(() => internalHost.assertCertificateAccess(access, "-3"), /Invalid certificate/);
		await assert.rejects(() => internalHost.assertCertificateAccess(access, 1.5), /Invalid certificate/);
	});
});

describe("DNS challenge with the token from Settings -> Cloudflare", () => {
	it("cloudflare without own token: uses the settings token by reference, never copies it", async (t) => {
		const { inserted, request } = await createDnsCert(t, { dns_challenge: true, dns_provider: "cloudflare" });
		assert.equal(inserted.meta.dns_credentials_source, CLOUDFLARE_SETTINGS_SOURCE);
		assert.equal(inserted.meta.dns_provider_credentials, undefined);
		assert.ok(!JSON.stringify(inserted).includes(SETTINGS_TOKEN));
		assert.equal(request.mock.callCount(), 1);
	});

	it("the unchanged template placeholder counts as 'no token'", async (t) => {
		const { inserted } = await createDnsCert(t, {
			dns_challenge: true,
			dns_provider: "cloudflare",
			dns_provider_credentials:
				"# Cloudflare API token\ndns_cloudflare_api_token=0123456789abcdef0123456789abcdef01234567",
		});
		assert.equal(inserted.meta.dns_credentials_source, CLOUDFLARE_SETTINGS_SOURCE);
		assert.equal(inserted.meta.dns_provider_credentials, undefined);
	});

	it("an own token on the certificate is kept and used as before", async (t) => {
		const own = "dns_cloudflare_api_token = cfut_ownTokenOwnTokenOwnTokenOwnToken";
		const { inserted } = await createDnsCert(t, {
			dns_challenge: true,
			dns_provider: "cloudflare",
			dns_provider_credentials: own,
		});
		assert.equal(inserted.meta.dns_provider_credentials, own);
		assert.equal(inserted.meta.dns_credentials_source, undefined);
	});

	it("DNS challenge without provider defaults to Cloudflare when the settings token is usable", async (t) => {
		const { inserted } = await createDnsCert(t, { dns_challenge: true });
		assert.equal(inserted.meta.dns_provider, "cloudflare");
		assert.equal(inserted.meta.dns_credentials_source, CLOUDFLARE_SETTINGS_SOURCE);
	});

	it("a client can not set the source itself (stripped, then decided by the server)", async (t) => {
		const own = "dns_cloudflare_api_token = cfut_ownTokenOwnTokenOwnTokenOwnToken";
		const { inserted } = await createDnsCert(t, {
			dns_challenge: true,
			dns_provider: "cloudflare",
			dns_provider_credentials: own,
			dns_credentials_source: CLOUDFLARE_SETTINGS_SOURCE,
		});
		assert.equal(inserted.meta.dns_credentials_source, undefined);
	});

	it("non-admins only get the settings token when it is released for all users", async (t) => {
		await assert.rejects(
			() => createDnsCert(t, { dns_challenge: true, dns_provider: "cloudflare" }, user),
			(err) => err instanceof errs.ValidationError && /not released for your account/.test(err.message),
		);
		writeSettings({ api_token: SETTINGS_TOKEN, allow_all_users: true });
		const { inserted } = await createDnsCert(t, { dns_challenge: true, dns_provider: "cloudflare" }, user);
		assert.equal(inserted.meta.dns_credentials_source, CLOUDFLARE_SETTINGS_SOURCE);
	});

	it("no token anywhere: a clear 400 before certbot runs, no row written", async (t) => {
		writeSettings({});
		let inserts = 0;
		t.mock.method(certificateModel, "query", () => ({
			insertAndFetch: async () => {
				inserts++;
				return {};
			},
		}));
		t.mock.method(cloudflareDns, "resolveActor", async () => admin);
		await assert.rejects(
			() =>
				internalCertificate.create(access, {
					provider: "letsencrypt",
					domain_names: ["a.example.com"],
					meta: { dns_challenge: true, dns_provider: "cloudflare", dns_provider_credentials: "" },
				}),
			(err) => err.status === 400 && /Settings -> Cloudflare/.test(err.message),
		);
		assert.equal(inserts, 0);
	});

	it("other providers without credentials get a clear 400", async (t) => {
		t.mock.method(cloudflareDns, "resolveActor", async () => admin);
		await assert.rejects(
			() =>
				internalCertificate.create(access, {
					provider: "letsencrypt",
					domain_names: ["a.example.com"],
					meta: { dns_challenge: true, dns_provider: "hetzner" },
				}),
			/credentials for hetzner are missing/,
		);
	});

	it("dnsCredentialsFor reads the current settings token at run time (renewals follow a rotated token)", () => {
		const meta = { dns_provider: "cloudflare", dns_credentials_source: CLOUDFLARE_SETTINGS_SOURCE };
		assert.match(dnsCredentialsFor(meta), new RegExp(`dns_cloudflare_api_token = ${SETTINGS_TOKEN}`));
		writeSettings({ api_token: "cfut_rotatedTokenRotatedTokenRotatedToken" });
		assert.match(dnsCredentialsFor(meta), /cfut_rotatedTokenRotatedTokenRotatedToken/);
		writeSettings({});
		assert.throws(() => dnsCredentialsFor(meta), /none is stored there/);
		// stored credentials win, legacy certs without anything stay null
		assert.equal(dnsCredentialsFor({ ...meta, dns_provider_credentials: "x=y" }), "x=y");
		assert.equal(dnsCredentialsFor({ dns_provider: "cloudflare" }), null);
	});

	it("cloudflareTokenIn ignores the placeholder and accepts the legacy global key", () => {
		assert.equal(cloudflareTokenIn("dns_cloudflare_api_token=0123456789abcdef0123456789abcdef01234567"), null);
		assert.equal(cloudflareTokenIn("# Cloudflare API token\n"), null);
		assert.equal(cloudflareTokenIn("dns_cloudflare_api_token = abc_def"), "abc_def");
		assert.ok(cloudflareTokenIn("dns_cloudflare_email = a@b.c\ndns_cloudflare_api_key = 123"));
	});

	it("stale cleanup removes a leftover credentials file of a settings-token certificate", async (t) => {
		const dir = path.join(process.env.NPM_LETSENCRYPT_ROOT, "credentials");
		fs.mkdirSync(dir, { recursive: true });
		fs.writeFileSync(path.join(dir, "credentials-31"), "dns_cloudflare_api_token = x\n");
		fs.writeFileSync(path.join(dir, "credentials-32"), "legacy only copy\n");
		t.mock.method(certificateModel, "query", () => ({
			findById: async (id) =>
				id === 31
					? {
							id,
							is_deleted: 0,
							meta: { dns_challenge: true, dns_credentials_source: CLOUDFLARE_SETTINGS_SOURCE },
						}
					: { id, is_deleted: 0, meta: { dns_challenge: true } },
		}));
		await removeStaleCredentialsFiles();
		assert.equal(fs.existsSync(path.join(dir, "credentials-31")), false);
		assert.equal(fs.existsSync(path.join(dir, "credentials-32")), true);
	});

	it("certificate update() keeps the server-set source and ignores one sent by the client", async (t) => {
		t.mock.method(internalCertificate, "get", async () => ({ id: 5, provider: "letsencrypt", meta: {} }));
		let patched;
		t.mock.method(certificateModel, "query", () => ({
			patchAndFetchById: async (id, data) => {
				patched = structuredClone(data);
				return { id, ...data };
			},
		}));
		t.mock.method(internalAuditLog, "add", async () => {});
		await internalCertificate.update(access, {
			id: 5,
			meta: { dns_challenge: true, dns_credentials_source: CLOUDFLARE_SETTINGS_SOURCE },
		});
		assert.equal(patched.meta.dns_credentials_source, undefined);
	});

	it("certificate update() keeps a stored source even when the client omits it", async (t) => {
		t.mock.method(internalCertificate, "get", async () => ({
			id: 6,
			provider: "letsencrypt",
			meta: {
				dns_challenge: true,
				dns_provider: "cloudflare",
				dns_credentials_source: CLOUDFLARE_SETTINGS_SOURCE,
			},
		}));
		let patched;
		t.mock.method(certificateModel, "query", () => ({
			patchAndFetchById: async (id, data) => {
				patched = structuredClone(data);
				return { id, ...data };
			},
		}));
		t.mock.method(internalAuditLog, "add", async () => {});
		await internalCertificate.update(access, { id: 6, meta: { dns_challenge: true, dns_provider: "cloudflare" } });
		assert.equal(patched.meta.dns_credentials_source, CLOUDFLARE_SETTINGS_SOURCE);
	});
});

describe("certbot failures are a readable 400", () => {
	it("maps the real 'credentials missing' stderr and hides the credentials path", () => {
		const stderr = [
			"Saving debug log to /data/logs/letsencrypt.log",
			"/opt/npm/letsencrypt/credentials/credentials-136: Either dns_cloudflare_api_token (recommended), or dns_cloudflare_email and dns_cloudflare_api_key are required. (see https://dash.cloudflare.com/?to=/:account/profile/api-tokens)",
			"Ask for help or search for solutions at https://community.letsencrypt.org. See the logfile /data/logs/letsencrypt.log or re-run Certbot with -v for more details.",
		].join("\n");
		const mapped = certbotFailure(new errs.CommandError(stderr, 1));
		assert.ok(mapped instanceof errs.ValidationError);
		assert.equal(mapped.status, 400);
		assert.equal(mapped.public, true);
		assert.match(mapped.message, /^Let's Encrypt did not issue the certificate: .*dns_cloudflare_api_token/);
		assert.ok(!mapped.message.includes("/opt/npm"));
		assert.ok(!mapped.message.includes("Ask for help"));
	});

	it("leaves non-certbot errors alone", () => {
		const err = new errs.ValidationError("x");
		assert.equal(certbotFailure(err), err);
	});
});

describe("proxy-host create() with a new certificate", () => {
	const setup = (t, { certError = null, dnsStatus = "synced" } = {}) => {
		const order = [];
		const deleted = [];
		t.mock.method(internalNginx, "assertSafeHostFields", () => {});
		t.mock.method(internalHost, "assertHostnamesFree", async () => {});
		const patches = [];
		const qb = {
			insertAndFetch: async (data) => ({ id: 73, ...data }),
			where: () => qb,
			patch: async (p) => {
				patches.push(p);
				return 1;
			},
			deleteById: async (id) => {
				deleted.push(id);
				order.push("delete-host");
				return 1;
			},
		};
		t.mock.method(proxyHostModel, "query", () => qb);
		t.mock.method(cloudflareDns, "resolveActor", async () => admin);
		const sync = t.mock.method(cloudflareDns, "syncProxyHost", async (row, _actor, options) => {
			order.push(row.certificate_id ? "dns-sync-final" : "dns-sync");
			if (options?.created) options.created["n.example.com|A"] = { id: "a".repeat(32), zone: "example.com" };
			return {
				...row,
				meta: {
					...row.meta,
					cloudflare_dns: {
						enabled: true,
						status: dnsStatus,
						error: dnsStatus === "error" ? "zone not found" : null,
						records:
							dnsStatus === "error"
								? {}
								: { "n.example.com|A": { id: "a".repeat(32), zone: "example.com" } },
					},
				},
			};
		});
		const removeCreated = t.mock.method(cloudflareDns, "removeCreatedRecords", async () => {
			order.push("dns-remove");
		});
		const cert = t.mock.method(internalCertificate, "createQuickCertificate", async () => {
			order.push("cert");
			if (certError) throw certError;
			return { id: 137 };
		});
		t.mock.method(internalProxyHost, "get", async () => ({ id: 73, certificate_id: 137, meta: {} }));
		t.mock.method(internalNginx, "configure", async () => {
			order.push("nginx");
			return { nginx_online: true };
		});
		const deleteConfig = t.mock.method(internalNginx, "deleteConfig", async () => {
			order.push("nginx-delete");
		});
		t.mock.method(internalNginx, "reload", async () => {
			order.push("nginx-reload");
		});
		const audit = t.mock.method(internalAuditLog, "add", async () => {});
		return { order, deleted, patches, sync, removeCreated, cert, audit, deleteConfig };
	};

	const body = (meta = {}) => ({
		domain_names: ["n.example.com"],
		forward_host: "10.0.0.1",
		certificate_id: "new",
		meta: { cloudflare_dns: { enabled: true, proxied: false }, ...meta },
	});

	it("creates the DNS records first, then requests the certificate", async (t) => {
		const m = setup(t);
		const res = await internalProxyHost.create(access, body());
		assert.equal(res.id, 73);
		assert.deepEqual(m.order, ["dns-sync", "cert", "nginx", "dns-sync-final"]);
		assert.equal(m.patches.length, 1);
		assert.equal(m.patches[0].certificate_id, 137);
		assert.equal(m.deleted.length, 0);
	});

	it("certificate failure: removes nginx conf, host and only the records created in this run; 400 passed on", async (t) => {
		const m = setup(t, { certError: new errs.ValidationError("Let's Encrypt did not issue the certificate: x") });
		await assert.rejects(() => internalProxyHost.create(access, body()), /did not issue the certificate/);
		assert.deepEqual(m.order, ["dns-sync", "cert", "nginx-delete", "nginx-reload", "delete-host", "dns-remove"]);
		assert.deepEqual(m.deleted, [73]);
		assert.equal(m.deleteConfig.mock.calls[0].arguments[0], "proxy_host");
		assert.equal(m.deleteConfig.mock.calls[0].arguments[2], true);
		assert.deepEqual(m.removeCreated.mock.calls[0].arguments[2], {
			"n.example.com|A": { id: "a".repeat(32), zone: "example.com" },
		});
		assert.equal(m.audit.mock.callCount(), 0);
	});

	it("a failing cleanup step does not hide the original error or skip the others", async (t) => {
		const m = setup(t, { certError: new errs.ValidationError("cert failed") });
		t.mock.method(internalNginx, "reload", async () => {
			throw new Error("nginx -t failed");
		});
		await assert.rejects(() => internalProxyHost.create(access, body()), /cert failed/);
		assert.deepEqual(m.deleted, [73]);
		assert.equal(m.removeCreated.mock.callCount(), 1);
	});

	it("a Cloudflare error alone does not block: the certificate is still requested (domain may be hosted elsewhere)", async (t) => {
		const m = setup(t, { dnsStatus: "error" });
		await internalProxyHost.create(access, body());
		assert.equal(m.cert.mock.callCount(), 1);
		assert.equal(m.deleted.length, 0);
	});

	it("Cloudflare error plus certificate failure: the message names both", async (t) => {
		const m = setup(t, {
			dnsStatus: "error",
			certError: new errs.ValidationError("Let's Encrypt did not issue the certificate: NXDOMAIN"),
		});
		await assert.rejects(
			() => internalProxyHost.create(access, body()),
			(err) => err.status === 400 && /NXDOMAIN \(Cloudflare DNS: zone not found\)/.test(err.message),
		);
		assert.deepEqual(m.deleted, [73]);
	});

	it("without Cloudflare DNS the order is unchanged: certificate, then nginx", async (t) => {
		const m = setup(t);
		await internalProxyHost.create(access, { ...body(), meta: {} });
		assert.deepEqual(m.order.slice(0, 2), ["cert", "nginx"]);
	});

	it("certificate_id 0 (coerced to '0') creates a host without certificate", async (t) => {
		const m = setup(t);
		await internalProxyHost.create(access, { ...body(), certificate_id: "0", meta: {} });
		assert.equal(m.cert.mock.callCount(), 0);
	});
});

describe("Cloudflare sync reports only records it created", () => {
	const fakeCloudflare = (t, existing) => {
		const calls = [];
		t.mock.method(globalThis, "fetch", async (url, options = {}) => {
			const u = new URL(url);
			const method = options.method || "GET";
			calls.push(`${method} ${u.pathname}${u.search}`);
			let result;
			if (u.pathname === "/client/v4/zones")
				result = [{ id: "z".repeat(32).replace(/z/g, "f"), name: "example.com" }];
			else if (method === "GET" && u.pathname.endsWith("/dns_records")) {
				const type = u.searchParams.get("type");
				result = existing.filter((r) => r.type === type);
			} else if (method === "POST") result = { id: "b".repeat(32), ...JSON.parse(options.body) };
			else if (method === "PUT") result = { id: u.pathname.split("/").pop(), ...JSON.parse(options.body) };
			else result = {};
			return { ok: true, status: 200, json: async () => ({ success: true, result }) };
		});
		return calls;
	};

	it("an adopted hand-made A record is not in 'created', a new AAAA record is", async (t) => {
		writeSettings({ api_token: SETTINGS_TOKEN, ipv4: "203.0.113.5", ipv6: "2001:db8::5" });
		const calls = fakeCloudflare(t, [
			{ id: "c".repeat(32), type: "A", name: "n.example.com", content: "203.0.113.5", proxied: true },
		]);
		t.mock.method(proxyHostModel, "query", () => ({ where: () => ({ patch: async () => 1 }) }));
		const created = {};
		const res = await cloudflareDns.syncProxyHost(
			{
				id: 73,
				certificate_id: 0,
				domain_names: ["n.example.com"],
				meta: { cloudflare_dns: { enabled: true, proxied: false } },
			},
			admin,
			{ created },
		);
		assert.equal(res.meta.cloudflare_dns.status, "synced");
		assert.deepEqual(Object.keys(created), ["n.example.com|AAAA"]);
		assert.equal(created["n.example.com|AAAA"].id, "b".repeat(32));
		assert.ok(
			calls.some((c) => c.startsWith(`PUT /client/v4/zones/${"f".repeat(32)}/dns_records/${"c".repeat(32)}`)),
		);
	});
});

describe("adopted hand-made Cloudflare records after a failed create", () => {
	const url = `/client/v4/zones/${"f".repeat(32)}/dns_records/${"c".repeat(32)}`;
	/** One hand-made A record at a stubbed Cloudflare; returns the record as it is after the failed create. */
	const failedCreate = async (t, handMade, meanwhile = {}) => {
		writeSettings({ api_token: SETTINGS_TOKEN, ipv4: "203.0.113.5" });
		const record = {
			id: "c".repeat(32),
			type: "A",
			name: "n.example.com",
			content: "203.0.113.5",
			ttl: 1,
			...handMade,
		};
		t.mock.method(globalThis, "fetch", async (target, options = {}) => {
			const { pathname } = new URL(target);
			let result = record;
			if (pathname === "/client/v4/zones") result = [{ id: "f".repeat(32), name: "example.com" }];
			else if (pathname.endsWith("/dns_records")) result = [{ ...record }];
			else assert.equal(pathname, url);
			if (options.method === "PUT") Object.assign(record, JSON.parse(options.body));
			return { ok: true, status: 200, json: async () => ({ success: true, result }) };
		});
		const qb = {
			insertAndFetch: async (d) => ({ id: 73, ...d }),
			where: () => qb,
			patch: async () => 1,
			deleteById: async () => 1,
		};
		t.mock.method(proxyHostModel, "query", () => qb);
		t.mock.method(internalNginx, "assertSafeHostFields", () => {});
		t.mock.method(internalNginx, "deleteConfig", async () => {});
		t.mock.method(internalNginx, "reload", async () => {});
		t.mock.method(internalHost, "assertHostnamesFree", async () => {});
		t.mock.method(cloudflareDns, "resolveActor", async () => admin);
		let adopted;
		t.mock.method(internalCertificate, "createQuickCertificate", async () => {
			adopted = { ...record };
			Object.assign(record, meanwhile);
			throw new errs.ValidationError("no cert");
		});
		const meta = { cloudflare_dns: { enabled: true, proxied: !handMade.proxied } };
		const body = { domain_names: ["n.example.com"], forward_host: "10.0.0.1", certificate_id: "new", meta };
		await assert.rejects(() => internalProxyHost.create(access, body), /no cert/);
		assert.equal(adopted.proxied, !handMade.proxied);
		assert.equal(adopted.comment, "Managed by FloppyGuard");
		return record;
	};

	for (const proxied of [true, false]) {
		it(`sets proxied=${proxied}, TTL and comment back`, async (t) => {
			const record = await failedCreate(t, { proxied, comment: "mine", ttl: proxied ? 1 : 300 });
			assert.deepEqual([record.proxied, record.comment, record.ttl], [proxied, "mine", proxied ? 1 : 300]);
		});
	}

	it("leaves a record alone that someone changed in the meantime", async (t) => {
		const record = await failedCreate(t, { proxied: true, comment: null }, { comment: "changed by hand" });
		assert.deepEqual([record.proxied, record.comment], [false, "changed by hand"]);
	});
});

describe("certbot calls report a readable 400", () => {
	it("HTTP challenge: certbot stderr becomes a ValidationError", async (t) => {
		t.mock.method(utils, "execFile", async () => {
			throw new errs.CommandError(
				"Some challenges have failed.\nDetail: DNS problem: NXDOMAIN looking up A for n.example.com",
				1,
			);
		});
		await assert.rejects(
			() =>
				internalCertificate.requestLetsEncryptSsl(
					{ id: 5, domain_names: ["n.example.com"], meta: {} },
					"a@example.com",
				),
			(err) => err.status === 400 && /NXDOMAIN/.test(err.message) && !/Some challenges/.test(err.message),
		);
	});

	it("own Cloudflare credentials that can not be read are refused instead of silently replaced", async (t) => {
		t.mock.method(cloudflareDns, "resolveActor", async () => admin);
		await assert.rejects(
			() =>
				internalCertificate.create(access, {
					provider: "letsencrypt",
					domain_names: ["a.example.com"],
					meta: {
						dns_challenge: true,
						dns_provider: "cloudflare",
						dns_provider_credentials: "dns_cloudflare_token = abc",
					},
				}),
			/credentials could not be read/,
		);
	});
});

describe("SSL options of a host created together with its certificate", () => {
	const kinds = [
		["proxy host", internalProxyHost, proxyHostModel, { forward_host: "10.0.0.1" }],
		["redirection host", internalRedirectionHost, redirectionHostModel, { forward_domain_name: "x.example.com" }],
		["404 host", internalDeadHost, deadHostModel, {}],
	];
	const allOn = { ssl_forced: true, http2_support: true, hsts_enabled: true, hsts_subdomains: true };
	const pickSsl = (o) => Object.fromEntries(Object.keys(allOn).map((k) => [k, o[k]]));

	/** In-memory row; returns the row before the certificate, the row nginx is configured with, and the audit meta. */
	const createHost = async (t, [, internal, model, extra], body, certError = null) => {
		let row = null;
		const seen = {};
		t.mock.method(internalNginx, "assertSafeHostFields", () => {});
		t.mock.method(internalHost, "assertHostnamesFree", async () => {});
		t.mock.method(internalHost, "assertCertificateAccess", async () => {});
		const qb = {
			insertAndFetch: async (data) => {
				row = { id: 80, ...data };
				return { ...row };
			},
			where: () => qb,
			patch: async (p) => {
				Object.assign(row, p);
				return 1;
			},
			deleteById: async () => {
				row = null;
				return 1;
			},
		};
		t.mock.method(model, "query", () => qb);
		t.mock.method(cloudflareDns, "resolveActor", async () => admin);
		t.mock.method(cloudflareDns, "syncProxyHost", async (r) => r);
		t.mock.method(internalCertificate, "createQuickCertificate", async () => {
			seen.whileIssuing = { ...row };
			if (certError) throw certError;
			return { id: 137 };
		});
		t.mock.method(internal, "get", async () => ({ ...row }));
		t.mock.method(internalNginx, "configure", async (_model, _type, r) => {
			seen.nginx = { ...r };
			return { nginx_online: true };
		});
		t.mock.method(internalNginx, "deleteConfig", async () => {});
		t.mock.method(internalNginx, "reload", async () => {});
		t.mock.method(internalAuditLog, "add", async (_access, entry) => {
			seen.audit = entry.meta;
		});
		const promise = internal.create(access, { domain_names: ["n.example.com"], meta: {}, ...extra, ...body });
		if (certError) await assert.rejects(promise, certError);
		else await promise;
		return { ...seen, row };
	};

	for (const kind of kinds) {
		it(`${kind[0]}: requested options are applied once the certificate exists`, async (t) => {
			const r = await createHost(t, kind, { certificate_id: "new", ...allOn });
			assert.equal(r.nginx.certificate_id, 137);
			assert.deepEqual(pickSsl(r.nginx), allOn);
			// no redirect to https while there is no certificate yet
			assert.equal(r.whileIssuing.ssl_forced, false);
			assert.equal(r.audit.certificate_id, 137);
			assert.deepEqual(pickSsl(r.audit), allOn);
		});

		it(`${kind[0]}: options that were not requested stay off, HSTS needs force SSL`, async (t) => {
			const r = await createHost(t, kind, { certificate_id: "new", ...allOn, ssl_forced: false });
			assert.deepEqual(pickSsl(r.nginx), {
				ssl_forced: false,
				http2_support: true,
				hsts_enabled: false,
				hsts_subdomains: false,
			});
		});

		it(`${kind[0]}: without a certificate the options are still switched off`, async (t) => {
			const r = await createHost(t, kind, { certificate_id: 0, ...allOn });
			assert.equal(r.whileIssuing, undefined);
			assert.equal(r.nginx.ssl_forced, false);
			assert.equal(r.nginx.hsts_enabled, false);
		});

		it(`${kind[0]}: a failed certificate leaves neither the host nor a "created" audit entry behind`, async (t) => {
			const r = await createHost(
				t,
				kind,
				{ certificate_id: "new", ...allOn },
				new errs.ValidationError("no cert"),
			);
			assert.equal(r.whileIssuing.id, 80);
			assert.equal(r.row, null);
			assert.equal(r.nginx, undefined);
			assert.equal(r.audit, undefined);
		});
	}
});
