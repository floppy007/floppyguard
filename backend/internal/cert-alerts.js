/**
 * Zertifikats-Warnungen: Erneuerung fehlgeschlagen / läuft bald ab / abgelaufen.
 *
 * Der Zustand liegt in /data/cert-renewal-state.json (übersteht Neustarts; vorher hielt nur eine Map im
 * Arbeitsspeicher die Fehlversuche, ein Fehlschlag verschwand still im Log):
 *   certs[id] = { state: "failed"|"not_loaded", failures, error, since, last_attempt, next_attempt, last_mail_at, name }
 *   recovered = behobene Einträge, deren Entwarnung noch nicht verschickt ist
 *   nginx     = Fehler der regelmäßigen Prüfung (nginx-check.js)
 * Mails: beim ersten Fehlschlag, danach höchstens alle 24 h solange es klemmt, Entwarnung bei Erfolg, je Ursache eine;
 * "läuft bald ab" höchstens einmal pro Tag (Liste aller betroffenen). Die Oberfläche zeigt problems().
 */
import fs from "node:fs";
import moment from "moment";
import { ssl as logger } from "../logger.js";
import certificateModel from "../models/certificate.js";
import { nginxErrorText } from "./nginx.js";
import internalNotifications from "./notifications.js";

export const statePath = () => process.env.FG_CERT_STATE || `${process.env.DATA_DIR || "/data"}/cert-renewal-state.json`;
export const MAIL_EVERY_MS = 24 * 60 * 60 * 1000;

export const readState = () => {
	try {
		const s = JSON.parse(fs.readFileSync(statePath(), "utf8"));
		return {
			certs: s.certs && typeof s.certs === "object" ? s.certs : {},
			recovered: Array.isArray(s.recovered) ? s.recovered : [],
			nginx: s.nginx || null,
			expiring_mail_day: s.expiring_mail_day || null,
		};
	} catch {
		return { certs: {}, recovered: [], nginx: null, expiring_mail_day: null };
	}
};

export const writeState = (s) => {
	const tmp = `${statePath()}.${process.pid}.tmp`;
	fs.writeFileSync(tmp, JSON.stringify(s, null, 2), { mode: 0o600 });
	fs.renameSync(tmp, statePath());
};

const certName = (c) => c?.nice_name || (Array.isArray(c?.domain_names) ? c.domain_names.join(", ") : `#${c?.id}`);
const fmt = (ms) => (ms ? new Date(ms).toLocaleString("de-DE", { timeZone: "Europe/Berlin" }) : "–");
const date = (d) => (d ? moment(d).format("DD.MM.YYYY HH:mm") : "–");
const shortError = (err) => nginxErrorText(err).slice(0, 600);
const names = (list) => (list.length > 2 ? `${list[0].name} und ${list.length - 1} weitere` : list.map((c) => c.name).join(" und "));

const recoveredMail = (list) => ({
	event: "cert_failed",
	level: "ok",
	subject: `Zertifikat wieder in Ordnung: ${names(list)}`,
	title: list.length > 1 ? "Zertifikate wieder in Ordnung" : "Zertifikat wieder in Ordnung",
	intro: "Erneuert und von nginx geladen.",
	rows: [
		...list.map((c) => [`${c.name} (#${c.id})`, `gültig bis ${date(c.expires_on)}`]),
		["Problem bestand seit", fmt(Math.min(...list.map((c) => c.since)))],
		["Behoben", fmt(Math.max(...list.map((c) => c.at)))],
	],
	action: { label: "Zertifikate öffnen", path: "/certificates" },
});

const wasMailed = (c) => Boolean(c?.mailed || c?.last_mail_at);

const record = (certificate, fields, now) => {
	const s = readState();
	const prev = s.certs[certificate.id];
	// Wechselt die Art des Problems, ist das eine neue Nachricht wert
	const same = prev?.state === fields.state;
	const entry = {
		...fields,
		name: certName(certificate),
		since: same ? prev.since : now,
		last_attempt: now,
		expires_on: certificate.expires_on || null,
		last_mail_at: same ? prev.last_mail_at || null : null,
		// Wurde je eine Mail verschickt, gehört am Ende eine Entwarnung dazu
		mailed: wasMailed(prev),
	};
	s.certs[certificate.id] = entry;
	writeState(s);
	return entry;
};

const failedMail = (list) => ({
	event: "cert_failed",
	level: "error",
	subject: `Zertifikat-Erneuerung fehlgeschlagen: ${names(list)}`,
	title: list.length > 1 ? `${list.length} Zertifikate konnten nicht erneuert werden` : "Zertifikat konnte nicht erneuert werden",
	intro: "Die automatische Erneuerung ist fehlgeschlagen. FloppyGuard versucht es weiter, bitte trotzdem prüfen, bevor ein Zertifikat abläuft.",
	rows: [
		...list.map((c) => [
			`${c.name} (#${c.id})`,
			`läuft ab ${date(c.expires_on)}, ${c.failures} Versuch(e), nächster ${fmt(c.next_attempt)}`,
		]),
		["Fehler", list[0].error],
		["Fehlschlag seit", fmt(Math.min(...list.map((c) => c.since)))],
	],
	action: { label: "Zertifikate öffnen", path: "/certificates" },
});

const notLoadedMail = (list) => ({
	event: "cert_failed",
	level: "warning",
	subject: `Zertifikat erneuert, aber nicht geladen: ${names(list)}`,
	title: list.length > 1 ? `${list.length} Zertifikate erneuert, aber nicht geladen` : "Zertifikat erneuert, aber nicht geladen",
	intro: "Die Erneuerung hat geklappt. nginx konnte aber nicht neu geladen werden und liefert noch das alte Zertifikat aus. Ursache ist die nginx-Konfiguration, nicht das Zertifikat. nginx und den Server bis zur Behebung nicht neu starten. FloppyGuard lädt stündlich erneut.",
	rows: [
		...list.map((c) => [`${c.name} (#${c.id})`, `neu gültig bis ${date(c.expires_on)}`]),
		["nginx meldet", list[0].error],
		["Besteht seit", fmt(Math.min(...list.map((c) => c.since)))],
	],
	action: { label: "Zertifikate öffnen", path: "/certificates" },
});

let flushTail = Promise.resolve();
const flush = async ({ now = Date.now(), notify = internalNotifications.send } = {}) => {
	const groups = new Map();
	for (const [id, c] of Object.entries(readState().certs)) {
		const key = `${c.state}|${c.error}`;
		groups.set(key, [...(groups.get(key) || []), { id, ...c }]);
	}
	for (const list of groups.values()) {
		if (!list.some((c) => !c.last_mail_at || now - c.last_mail_at >= MAIL_EVERY_MS)) continue;
		const r = await notify(list[0].state === "not_loaded" ? notLoadedMail(list) : failedMail(list));
		if (!r.ok) continue;
		// Neu lesen: während des Versands kann sich der Zustand geändert haben
		const s = readState();
		for (const { id } of list) if (s.certs[id]) Object.assign(s.certs[id], { last_mail_at: now, mailed: true });
		writeState(s);
	}
	const { recovered } = readState();
	if (!recovered.length) return;
	const r = await notify(recoveredMail(recovered));
	const sent = new Set(recovered.map((c) => `${c.id}|${c.at}`));
	const s = readState();
	// Nicht zugestellt: der nächste Lauf versucht es erneut, aber höchstens 24 h lang
	s.recovered = s.recovered.filter((c) => (r.ok ? !sent.has(`${c.id}|${c.at}`) : now - c.at < MAIL_EVERY_MS));
	writeState(s);
};

const internalCertAlerts = {
	/** Fehlversuche nach Neustart wiederherstellen (für das Backoff in certificate.js). */
	restoreFailures: () => {
		const out = new Map();
		for (const [id, c] of Object.entries(readState().certs)) {
			if (c.state === "failed") out.set(Number(id), { failures: c.failures || 1, nextAttempt: c.next_attempt || 0 });
		}
		return out;
	},

	/** Fehlgeschlagene Erneuerung merken; die Mail verschickt flushMails(). */
	recordFailure: (certificate, err, failures, nextAttempt, { now = Date.now() } = {}) =>
		record(certificate, { state: "failed", failures, next_attempt: nextAttempt, error: shortError(err) }, now),

	/** Erneuert und auf der Platte, aber nginx liefert noch das alte Zertifikat aus. */
	recordNotLoaded: (certificate, err, { now = Date.now() } = {}) =>
		record(certificate, { state: "not_loaded", failures: 0, next_attempt: null, error: shortError(err) }, now),

	hasNotLoaded: () => Object.values(readState().certs).some((c) => c.state === "not_loaded"),

	/** Erneuerung hat geklappt und nginx liefert das Zertifikat aus: Zustand löschen, Entwarnung vormerken. */
	recordSuccess: (certificate, { now = Date.now() } = {}) => {
		const s = readState();
		const prev = s.certs[certificate.id];
		if (!prev) return null;
		delete s.certs[certificate.id];
		if (wasMailed(prev)) {
			s.recovered.push({ id: certificate.id, name: certName(certificate), expires_on: certificate.expires_on || null, since: prev.since, at: now });
		}
		writeState(s);
		return prev;
	},

	/** nginx wurde neu geladen: damit sind alle „nicht geladenen“ Zertifikate aktiv. */
	recordReloaded: ({ now = Date.now() } = {}) => {
		for (const [id, c] of Object.entries(readState().certs)) {
			if (c.state === "not_loaded") internalCertAlerts.recordSuccess({ id, nice_name: c.name, expires_on: c.expires_on }, { now });
		}
	},

	/**
	 * Zustand an die Datenbank angleichen: gelöschte Zertifikate vergessen. Ist das Zertifikat neuer als beim
	 * vermerkten Fehlschlag, wurde es erneuert und nur nicht geladen (so speicherte es v2.8.3 und älter).
	 */
	reconcile: async ({ rows } = {}) => {
		if (!Object.keys(readState().certs).length) return;
		const live = new Map(
			(rows || (await certificateModel.query().where("is_deleted", 0).select("id", "expires_on"))).map((c) => [String(c.id), c]),
		);
		const s = readState();
		for (const [id, c] of Object.entries(s.certs)) {
			const cert = live.get(id);
			if (!cert) delete s.certs[id];
			else if (c.state === "failed" && c.expires_on && moment(cert.expires_on).isAfter(c.expires_on)) {
				Object.assign(c, { state: "not_loaded", error: shortError(c.error), expires_on: cert.expires_on, next_attempt: null });
			}
		}
		writeState(s);
	},

	/**
	 * Verschickt fällige Mails: eine je Ursache, nicht eine je Zertifikat. Ein Problem wird höchstens alle
	 * 24 h gemeldet, die Entwarnung einmal. Aufrufe laufen nacheinander, sonst ginge dieselbe Mail doppelt raus.
	 */
	flushMails: (opts) => {
		const run = flushTail.then(() => flush(opts));
		flushTail = run.catch(() => {});
		return run;
	},

	/** Zertifikat gelöscht → Zustand vergessen. */
	forget: (id) => {
		const s = readState();
		if (s.certs[id]) {
			delete s.certs[id];
			writeState(s);
		}
	},

	/**
	 * Alles, was die Oberfläche als Warnung zeigt: fehlgeschlagene Erneuerungen, abgelaufene und bald ablaufende
	 * Zertifikate (Let's Encrypt und eigene). `days` = Vorwarnzeit.
	 */
	problems: async ({ days = internalNotifications.get().expiring_days, now = Date.now(), rows } = {}) => {
		const certs =
			rows ||
			(await certificateModel
				.query()
				.where("is_deleted", 0)
				.select("id", "nice_name", "domain_names", "provider", "expires_on"));
		const state = readState().certs;
		const limit = now + days * 86400000;
		const out = [];
		for (const c of certs) {
			const exp = c.expires_on ? moment(c.expires_on).valueOf() : null;
			const failed = state[c.id] || null;
			const expired = exp !== null && exp <= now;
			const expiring = exp !== null && !expired && exp <= limit;
			if (!failed && !expired && !expiring) continue;
			out.push({
				id: c.id,
				name: certName(c),
				provider: c.provider,
				expires_on: c.expires_on,
				days_left: exp === null ? null : Math.floor((exp - now) / 86400000),
				kind: failed?.state === "not_loaded" ? "not_loaded" : expired ? "expired" : failed ? "failed" : "expiring",
				error: failed?.error || null,
				failures: failed?.failures || 0,
				since: failed?.since || null,
				next_attempt: failed?.next_attempt || null,
			});
		}
		const order = { expired: 0, failed: 1, not_loaded: 1, expiring: 2 };
		return out.sort((a, b) => order[a.kind] - order[b.kind] || (a.days_left ?? 0) - (b.days_left ?? 0));
	},

	/** Tägliche Mail "läuft bald ab / abgelaufen" (höchstens einmal pro Kalendertag). */
	checkExpiring: async ({ now = Date.now(), notify = internalNotifications.send, rows } = {}) => {
		const day = moment(now).format("YYYY-MM-DD");
		const s = readState();
		if (s.expiring_mail_day === day) return false;
		const list = (await internalCertAlerts.problems({ now, rows })).filter((p) => p.kind === "expired" || p.kind === "expiring");
		if (!list.length) return false;
		const r = await notify({
			event: "cert_expiring",
			level: list.some((p) => p.kind === "expired") ? "error" : "warning",
			subject: list.some((p) => p.kind === "expired")
				? `Zertifikat abgelaufen (${list.length})`
				: `Zertifikat läuft bald ab (${list.length})`,
			title: "Zertifikate laufen ab",
			intro: "Diese Zertifikate sind abgelaufen oder laufen bald ab:",
			rows: list.map((p) => [
				p.name,
				p.kind === "expired"
					? `abgelaufen am ${moment(p.expires_on).format("DD.MM.YYYY")}`
					: `noch ${p.days_left} Tag(e), bis ${moment(p.expires_on).format("DD.MM.YYYY")}`,
			]),
			action: { label: "Zertifikate öffnen", path: "/certificates" },
		});
		if (r.ok) {
			writeState({ ...readState(), expiring_mail_day: day });
		}
		return r.ok;
	},

	initTimer: () => {
		const run = () => internalCertAlerts.checkExpiring().catch((err) => logger.error(`Ablauf-Warnung: ${err.message}`));
		// unref: die Warn-Timer halten keinen Prozess (Tests, Skripte) allein am Leben
		setTimeout(run, 60 * 1000).unref();
		setInterval(run, 60 * 60 * 1000).unref();
	},
};

export default internalCertAlerts;
