import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fg-notify-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));
process.env.FG_NOTIFY_CONFIG = path.join(tmp, "notifications.json");
process.env.FG_CERT_STATE = path.join(tmp, "cert-state.json");

const { default: notify, validate, renderMail } = await import("./notifications.js");
const { default: alerts } = await import("./cert-alerts.js");
const { default: nginxCheck } = await import("./nginx-check.js");

const fakeTransport = () => {
	const sent = [];
	return {
		sent,
		sendMail: async (m) => {
			sent.push(m);
			return { messageId: "<x@y>" };
		},
	};
};
const base = {
	enabled: true,
	smtp: { host: "mail.example.com", port: 465, security: "ssl", user: "u@example.com", password: "geheim", from_name: "FloppyGuard", from_address: "fg@example.com" },
	recipients: ["Admin@Example.com"],
	app_url: "https://proxy.example.com/",
};

test("validate: Pflichtfelder, Adressen, Port, Passwort bleibt", () => {
	assert.throws(() => validate({ ...base, smtp: { ...base.smtp, port: 70000 } }), /Port/);
	assert.throws(() => validate({ ...base, recipients: ["kaputt"] }), /Empfänger/);
	assert.throws(() => validate({ ...base, recipients: [] }), /Mindestens einen Empfänger/);
	assert.throws(() => validate({ ...base, smtp: { ...base.smtp, host: "a b" } }), /SMTP-Server/);
	assert.throws(() => validate({ ...base, app_url: "javascript:alert(1)" }), /http/);
	assert.throws(() => validate({ ...base, smtp: { ...base.smtp, from_name: "x<y>" } }), /Absendername/);
	const v = validate(base);
	assert.deepEqual(v.recipients, ["admin@example.com"]);
	assert.equal(v.app_url, "https://proxy.example.com");
	const kept = validate({ ...base, smtp: { ...base.smtp, password: "" } }, v);
	assert.equal(kept.smtp.password, "geheim");
	assert.equal(validate({ ...base, clear_password: true }, v).smtp.password, "");
	assert.equal(validate({ ...base, enabled: false, recipients: [] }).enabled, false, "ausgeschaltet: Empfänger optional");
});

test("save/get: Passwort verlässt das Backend nie, Datei 0600", () => {
	const { settings, changed } = notify.save(base);
	assert.equal(settings.smtp.has_password, true);
	assert.equal(settings.smtp.password, undefined);
	assert.ok(changed.includes("smtp"));
	assert.equal(fs.statSync(process.env.FG_NOTIFY_CONFIG).mode & 0o777, 0o600);
	assert.equal(JSON.stringify(notify.get()).includes("geheim"), false);
});

test("renderMail: escaped, Knopf mit App-Adresse, Text-Fassung", () => {
	const { html, text } = renderMail({ title: "<b>x</b>", intro: "a & b", rows: [["Fehler", "<script>"]], level: "error", action: { label: "Öffnen", path: "/certificates" }, appUrl: "https://proxy.example.com" });
	assert.doesNotMatch(html, /<script>|<b>x<\/b>/);
	assert.match(html, /&lt;script&gt;/);
	assert.match(html, /href="https:\/\/proxy\.example\.com\/certificates"/);
	assert.match(html, /prefers-color-scheme: dark/);
	assert.match(text, /Fehler: <script>/);
	assert.match(text, /Öffnen: https:\/\/proxy\.example\.com\/certificates/);
});

test("send: Ereignis-Schalter, aus = nichts, Fehler wirft nicht", async () => {
	const t = fakeTransport();
	notify.save({ ...base, events: { cert_failed: false, cert_expiring: true } });
	assert.equal((await notify.send({ subject: "x", intro: "y", event: "cert_failed", transport: t })).ok, false);
	assert.equal((await notify.send({ subject: "x", intro: "y", event: "cert_expiring", transport: t })).ok, true);
	assert.equal(t.sent[0].subject, "[FloppyGuard] x");
	assert.deepEqual(t.sent[0].to, ["admin@example.com"]);
	assert.deepEqual(t.sent[0].from, { name: "FloppyGuard", address: "fg@example.com" });
	notify.save({ ...base, enabled: false });
	assert.equal((await notify.send({ subject: "x", intro: "y", transport: t })).ok, false);
	const r = await notify.test(undefined, { transport: { sendMail: async () => { throw new Error("535 auth failed"); } } });
	assert.deepEqual(r, { ok: false, message: "535 auth failed" });
	assert.equal((await notify.test("other@example.com", { transport: t })).ok, true, "Test geht auch ausgeschaltet");
	assert.deepEqual(t.sent.at(-1).to, ["other@example.com"]);
	await assert.rejects(notify.test("kein-mail", { transport: t }), /Ungültige/);
	notify.save(base);
});

const mailbox = () => {
	const mails = [];
	const notify = async (m) => {
		mails.push(m);
		return { ok: true };
	};
	return { mails, notify };
};
const HOUR = 3600000;

test("cert-alerts: erster Fehlschlag mailt, danach max. 1×/24 h, Erfolg = Entwarnung, Zustand übersteht Neustart", async () => {
	const { mails, notify: send } = mailbox();
	const cert = { id: 116, nice_name: "*.example.com", expires_on: "2026-11-30 13:06:54" };
	const t0 = Date.parse("2026-11-01T12:00:00Z");
	const fail = async (message, failures, now) => {
		alerts.recordFailure(cert, new Error(message), failures, now + 2 * HOUR, { now });
		await alerts.flushMails({ now, notify: send });
	};
	await fail("Invalid access token", 1, t0);
	await fail("Invalid access token", 2, t0 + HOUR);
	assert.equal(mails.length, 1, "zweiter Fehlschlag innerhalb 24 h: keine Mail");
	assert.match(mails[0].subject, /fehlgeschlagen: \*\.example\.com/);
	assert.equal(mails[0].action.path, "/certificates");
	await fail("x", 3, t0 + 24 * HOUR + 1);
	assert.equal(mails.length, 2, "nach 24 h wieder");
	assert.equal(alerts.restoreFailures().get(116).failures, 3);
	const probs = await alerts.problems({ days: 14, now: t0, rows: [{ ...cert, provider: "letsencrypt" }] });
	assert.equal(probs[0].kind, "failed");
	assert.match(probs[0].error, /x/);
	alerts.recordSuccess({ ...cert, expires_on: "2027-01-30 18:00:00" }, { now: t0 + 25 * HOUR });
	await alerts.flushMails({ notify: send });
	assert.equal(mails.length, 3);
	assert.match(mails[2].subject, /wieder in Ordnung/);
	assert.equal(alerts.restoreFailures().size, 0);
	alerts.recordSuccess(cert);
	await alerts.flushMails({ notify: send });
	assert.equal(mails.length, 3, "ohne vorherigen Fehler keine Entwarnung");
});

test("cert-alerts: fünf Zertifikate, eine Ursache = eine Mail „erneuert, aber nicht geladen“, eine Entwarnung", async () => {
	const { mails, notify: send } = mailbox();
	const now = Date.parse("2026-12-31T19:00:00Z");
	const rows = [82, 113, 116, 130, 133].map((id) => ({ id, nice_name: `d${id}.example`, provider: "letsencrypt", expires_on: "2027-03-31 17:57:11" }));
	// Zeitstempel und Prozessnummer unterscheiden sich je Aufruf, die Ursache nicht
	for (const [i, c] of rows.entries()) {
		alerts.recordNotLoaded(c, new Error(`2026/12/31 19:5${i}:49 [emerg] 40518${i}#40518${i}: a duplicate default server for 0.0.0.0:80 in /x/site.conf:6\nnginx: configuration file /etc/nginx/nginx.conf test failed\n`), { now: now + i });
	}
	await alerts.flushMails({ now: now + 10, notify: send });
	assert.equal(mails.length, 1);
	assert.match(mails[0].subject, /erneuert, aber nicht geladen: d82\.example und 4 weitere/);
	assert.doesNotMatch(JSON.stringify(mails[0]), /fehlgeschlagen/);
	assert.match(JSON.stringify(mails[0].rows), /\[emerg\] a duplicate default server/);
	assert.equal(alerts.restoreFailures().size, 0, "kein neuer Antrag bei Let's Encrypt");
	assert.equal(alerts.hasNotLoaded(), true);
	assert.deepEqual([...new Set((await alerts.problems({ days: 14, now, rows })).map((p) => p.kind))], ["not_loaded"]);
	await alerts.flushMails({ now: now + HOUR, notify: send });
	assert.equal(mails.length, 1);

	// Die nginx-Prüfung meldet dieselbe Ursache nicht noch einmal
	const broken = async () => {
		throw new Error("[emerg] a duplicate default server for 0.0.0.0:80 in /x/site.conf:6");
	};
	assert.ok(await nginxCheck.run({ now: now + HOUR, notify: send, check: broken }));
	assert.equal(mails.length, 1);

	alerts.recordReloaded({ now: now + 2 * HOUR });
	await alerts.flushMails({ now: now + 2 * HOUR, notify: send });
	assert.equal(mails.length, 2);
	assert.match(mails[1].subject, /wieder in Ordnung: d82\.example und 4 weitere/);
	assert.equal(alerts.hasNotLoaded(), false);
	await nginxCheck.run({ now: now + 2 * HOUR, notify: send, check: async () => {} });
	assert.equal(mails.length, 2, "keine zweite Entwarnung für dieselbe Ursache");
	assert.equal(nginxCheck.problem(), null);
});

test("cert-alerts: verschiedene Ursachen = getrennte Mails; Mail kam nicht an = nächster Lauf versucht es erneut", async () => {
	const { mails, notify: send } = mailbox();
	const now = Date.parse("2026-12-31T19:00:00Z");
	for (const [id, msg] of [[1, "dns"], [2, "dns"], [3, "token"]]) alerts.recordFailure({ id, nice_name: `c${id}` }, new Error(msg), 1, now, { now });
	await alerts.flushMails({ now, notify: async () => ({ ok: false }) });
	await alerts.flushMails({ now: now + 1, notify: send });
	assert.deepEqual(mails.map((m) => m.subject.split(": ")[1]), ["c1 und c2", "c3"]);
	for (const id of [1, 2, 3]) alerts.forget(id);
});

test("cert-alerts: gelöschte Zertifikate vergessen, Einträge von v2.8.3 als „nicht geladen“ übernehmen", async () => {
	const { mails, notify: send } = mailbox();
	const old = (pid) => `Zertifikat erneuert, aber nginx konnte nicht neu geladen werden: 2026/12/31 19:55:${pid} [emerg] ${pid}#${pid}: boom`;
	const entry = (pid) => ({ state: "failed", name: `d${pid}`, failures: 1, error: old(pid), since: 1, expires_on: "2027-01-30T18:41:59.000Z", last_mail_at: 1 });
	fs.writeFileSync(process.env.FG_CERT_STATE, JSON.stringify({ certs: { 10: entry(10), 11: entry(11), 12: entry(12) }, expiring_mail_day: null }));
	await alerts.reconcile({ rows: [10, 11].map((id) => ({ id, expires_on: "2027-03-31 17:57:11" })) });
	assert.equal(alerts.restoreFailures().size, 0);
	assert.equal(alerts.hasNotLoaded(), true);
	await alerts.flushMails({ now: 25 * HOUR, notify: send });
	assert.deepEqual(mails.map((m) => m.subject), ["Zertifikat erneuert, aber nicht geladen: d10 und d11"]);
	alerts.recordReloaded();
	await alerts.flushMails({ notify: send });
	assert.equal(mails.length, 2);
});

test("cert-alerts: gleichzeitige Läufe mailen nicht doppelt, Entwarnung geht bei Mailfehler nicht verloren", async () => {
	const { mails, notify } = mailbox();
	const slow = async (m) => {
		await new Promise((r) => setTimeout(r, 10));
		return notify(m);
	};
	const cert = { id: 20, nice_name: "c20" };
	alerts.recordFailure(cert, new Error("dns"), 1, 0);
	await Promise.all([alerts.flushMails({ notify: slow }), alerts.flushMails({ notify: slow })]);
	assert.equal(mails.length, 1);
	// Fehlschlag gemailt, dann erneuert aber nicht geladen, dann geladen: eine Entwarnung
	alerts.recordNotLoaded(cert, new Error("boom"));
	alerts.recordReloaded();
	await alerts.flushMails({ notify: async () => ({ ok: false }) });
	// Während des Versands kommt eine weitere Entwarnung dazu
	alerts.recordFailure({ id: 21, nice_name: "c21" }, new Error("dns"), 1, 0);
	await alerts.flushMails({
		notify: async (m) => {
			if (m.level === "ok") alerts.recordSuccess({ id: 21, nice_name: "c21" });
			return notify(m);
		},
	});
	await alerts.flushMails({ notify });
	assert.deepEqual(mails.map((m) => m.subject.replace(/.*: /, "")), ["c20", "c21", "c20", "c21"]);
	await alerts.flushMails({ notify });
	assert.equal(mails.length, 4);
});

test("nginx-check: Fehler mailt einmal je 24 h, übersteht Neustart, Entwarnung bei Behebung", async () => {
	const { mails, notify: send } = mailbox();
	const now = Date.parse("2026-12-31T06:00:00Z");
	const broken = async () => {
		throw new Error("2026/12/31 07:00:00 [emerg] 1#1: unknown directive");
	};
	const run = (at, check) => nginxCheck.run({ now: at, notify: send, check });
	assert.equal(await run(now, async () => {}), null);
	await run(now, broken);
	await run(now + HOUR, broken);
	assert.equal(mails.length, 1);
	assert.equal(nginxCheck.problem().error, "[emerg] unknown directive");
	assert.equal(nginxCheck.problem().since, now);
	await run(now + 24 * HOUR, broken);
	assert.equal(mails.length, 2);
	await run(now + 25 * HOUR, async () => {});
	assert.equal(mails.length, 3);
	assert.equal(mails[2].level, "ok");
	assert.equal(nginxCheck.problem(), null);
});

test("cert-alerts: läuft bald ab / abgelaufen – einmal pro Tag", async () => {
	const mails = [];
	const send = async (m) => {
		mails.push(m);
		return { ok: true };
	};
	const now = Date.parse("2026-11-20T08:00:00Z");
	const rows = [
		{ id: 1, nice_name: "bald.example.com", provider: "letsencrypt", expires_on: "2026-11-25 10:00:00" },
		{ id: 2, nice_name: "weg.example.com", provider: "other", expires_on: "2026-11-01 10:00:00" },
		{ id: 3, nice_name: "gut.example.com", provider: "letsencrypt", expires_on: "2027-02-01 10:00:00" },
	];
	const probs = await alerts.problems({ days: 14, now, rows });
	assert.deepEqual(probs.map((p) => [p.id, p.kind]), [[2, "expired"], [1, "expiring"]]);
	assert.equal(await alerts.checkExpiring({ now, notify: send, rows }), true);
	assert.equal(await alerts.checkExpiring({ now: now + 3600000, notify: send, rows }), false, "gleicher Tag");
	assert.equal(mails.length, 1);
	assert.equal(mails[0].level, "error");
	assert.equal(mails[0].rows.length, 2);
});
