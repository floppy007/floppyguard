// The default site must never give nginx a second default server for port 80 (incident 2026-12-31: the
// configuration was invalid for a day, renewed certificates were not loaded).
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, beforeEach, describe, it } from "node:test";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fg-default-site-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));
process.env.DATA_DIR = tmp;

const { default: utils } = await import("../lib/utils.js");
const { default: internalNginx, _testExports } = await import("./nginx.js");
const { default: internalSetting } = await import("./setting.js");
const { default: settingModel } = await import("../models/setting.js");

const conf = path.join(tmp, "nginx/default_host/site.conf");
const page = path.join(tmp, "nginx/default_www/index.html");
const BASE = "/etc/nginx/conf.d/base.conf";
const dumpOf = (listen) => `# configuration file /etc/nginx/nginx.conf:\nhttp {}\n# configuration file ${BASE}:\nserver { ${listen} }\n`;

describe("findHttpDefaultServers", () => {
	const find = (listen) => _testExports.findHttpDefaultServers(dumpOf(listen));
	it("finds every spelling of a default server on port 80", () => {
		for (const l of ["listen 80 default_server;", "listen 80 default;", "listen *:80 default_server;", "listen 0.0.0.0:80 reuseport default_server;", "listen [::]:80 default_server;"]) {
			assert.deepEqual(find(l), [BASE], l);
		}
	});
	it("ignores other ports, plain listeners, single addresses and comments", () => {
		for (const l of ["listen 80;", "listen 81 default_server;", "listen 443 ssl default_server;", "listen 10.0.0.1:80 default_server;", "# listen 80 default_server;\n"]) {
			assert.deepEqual(find(l), [], l);
		}
	});
});

describe("saving the default site", () => {
	const access = { can: async () => true };
	let calls;
	let stored;
	let baseListen;
	let testError;
	let patchError;
	const orig = { execFile: utils.execFile, query: settingModel.query };
	after(() => {
		utils.execFile = orig.execFile;
		settingModel.query = orig.query;
	});
	beforeEach(() => {
		fs.rmSync(path.join(tmp, "nginx"), { recursive: true, force: true });
		calls = [];
		baseListen = "listen 80;";
		testError = null;
		patchError = null;
		stored = { id: "default-site", value: "congratulations", meta: {} };
		utils.execFile = async (_cmd, args) => {
			calls.push(args[0] === "-s" ? "reload" : args[0]);
			if (args[0] === "-T") return dumpOf(baseListen);
			if (args[0] === "-t" && testError) throw new Error(testError);
			return "";
		};
		settingModel.query = () => ({
			where: () => ({
				first: async () => ({ ...stored }),
				patch: async (d) => {
					if (patchError) throw patchError;
					stored = { ...stored, ...d };
				},
			}),
		});
	});
	const save = (value, meta = {}) => internalSetting.update(access, { id: "default-site", value, meta });

	it("refuses a second default server and changes neither files nor the database", async () => {
		baseListen = "listen 80 default_server;";
		await assert.rejects(save("404"), (err) => err.public === true && err.message.includes(BASE));
		assert.equal(fs.existsSync(conf), false);
		assert.equal(stored.value, "congratulations");
		assert.equal(calls.includes("reload"), false);
	});

	it("allows going back to the welcome page even if the base owns port 80", async () => {
		fs.mkdirSync(path.dirname(conf), { recursive: true });
		fs.writeFileSync(conf, "server { listen 80 default; }");
		baseListen = "listen 80 default_server;";
		await save("congratulations");
		assert.doesNotMatch(fs.readFileSync(conf, "utf8"), /^\s*listen/m);
		assert.deepEqual(calls, ["-t", "reload"]);
	});

	it("writes the site, tests it and only then reloads", async () => {
		await save("404");
		assert.match(fs.readFileSync(conf, "utf8"), /listen 80 default_server;[\s\S]*return 404;/);
		assert.deepEqual(calls, ["-T", "-t", "reload"]);
		assert.equal(stored.value, "404");
	});

	it("puts the previous files back when nginx rejects the new ones, and says why", async () => {
		await save("html", { html: "<p>alt</p>" });
		const before = fs.readFileSync(conf, "utf8");
		assert.ok(before.includes(`root ${tmp}/nginx/default_www;`));
		calls = [];
		testError = "2026/12/31 20:00:00 [emerg] 7#7: boom in site.conf:3";
		await assert.rejects(save("html", { html: "<p>neu</p>" }), /vorherige Stand bleibt aktiv: \[emerg\] boom/);
		assert.equal(fs.readFileSync(conf, "utf8"), before);
		assert.equal(fs.readFileSync(page, "utf8"), "<p>alt</p>");
		assert.equal(stored.meta.html, "<p>alt</p>");
		assert.equal(calls.includes("reload"), false);
	});

	it("puts the previous site back when the database cannot be written", async () => {
		patchError = new Error("db down");
		await assert.rejects(save("444"), /db down/);
		assert.doesNotMatch(fs.readFileSync(conf, "utf8"), /return 444/);
	});

	it("never writes outside of its own data directory", () => {
		for (const type of ["default", "proxy_host", "stream"]) assert.ok(internalNginx.getConfigName(type, 1).startsWith(`${tmp}/nginx/`));
	});
});
