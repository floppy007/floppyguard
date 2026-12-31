/**
 * Regelmäßige Prüfung der nginx-Konfiguration (`nginx -t`).
 *
 * Eine kaputte Konfiguration fällt sonst erst beim nächsten Neuladen auf, und bei einem Neustart sind alle
 * Seiten weg. Geprüft wird stündlich, gemailt höchstens einmal in 24 h, dazu eine Entwarnung. Der Zustand
 * liegt neben dem der Zertifikate (cert-alerts.js).
 */
import { nginx as logger } from "../logger.js";
import { MAIL_EVERY_MS, readState, writeState } from "./cert-alerts.js";
import internalNginx, { nginxErrorText } from "./nginx.js";
import internalNotifications from "./notifications.js";

const time = (ms) => new Date(ms).toLocaleString("de-DE", { timeZone: "Europe/Berlin" });

const internalNginxCheck = {
	problem: () => {
		const { nginx } = readState();
		return nginx && !nginx.fixed_at ? { error: nginx.error, since: nginx.since } : null;
	},

	run: async ({ now = Date.now(), notify = internalNotifications.send, check = internalNginx.test } = {}) => {
		let error = null;
		try {
			await check();
		} catch (err) {
			error = nginxErrorText(err).slice(0, 600);
		}
		const s = readState();
		const prev = s.nginx;
		if (!error) {
			if (!prev) return null;
			const fixedAt = prev.fixed_at || now;
			if (!prev.fixed_at) logger.info("nginx -t is ok again");
			// Bleibt vermerkt, bis die Entwarnung zugestellt ist, höchstens aber 24 h
			writeState({ ...s, nginx: prev.last_mail_at ? { ...prev, fixed_at: fixedAt } : null });
			if (!prev.last_mail_at) return null;
			const r = await notify({
				event: "nginx_config",
				level: "ok",
				subject: "nginx-Konfiguration wieder in Ordnung",
				title: "nginx-Konfiguration wieder in Ordnung",
				intro: "Die Prüfung läuft wieder ohne Fehler durch.",
				rows: [
					["Fehler bestand seit", time(prev.since)],
					["Behoben", time(fixedAt)],
				],
			});
			if (r.ok || now - fixedAt >= MAIL_EVERY_MS) writeState({ ...readState(), nginx: null });
			return null;
		}

		logger.error(`nginx -t failed: ${error}`);
		const open = prev && !prev.fixed_at ? prev : null;
		const entry = { error, since: open?.since || now, last_mail_at: open?.last_mail_at || null };
		writeState({ ...s, nginx: entry });
		// Dieselbe Ursache steht schon in einer Mail „erneuert, aber nicht geladen“: keine zweite schicken
		const told = Object.values(s.certs).some(
			(c) => c.state === "not_loaded" && c.error === error && c.last_mail_at && now - c.last_mail_at < MAIL_EVERY_MS,
		);
		if (!told && (!entry.last_mail_at || now - entry.last_mail_at >= MAIL_EVERY_MS)) {
			const r = await notify({
				event: "nginx_config",
				level: "error",
				subject: "nginx-Konfiguration ist fehlerhaft",
				title: "nginx-Konfiguration ist fehlerhaft",
				intro: "Die Seiten laufen mit dem zuletzt geladenen Stand weiter. Änderungen werden nicht mehr wirksam, und nach einem Neustart von nginx oder des Servers wären alle Seiten weg. Bitte vorher beheben.",
				rows: [
					["Fehler", error],
					["Besteht seit", time(entry.since)],
				],
				action: { label: "FloppyGuard öffnen", path: "/" },
			});
			if (r.ok) {
				entry.last_mail_at = now;
				writeState({ ...readState(), nginx: entry });
			}
		}
		return entry;
	},

	initTimer: () => {
		const run = () => internalNginxCheck.run().catch((err) => logger.error(`nginx check: ${err.message}`));
		setTimeout(run, 2 * 60 * 1000).unref();
		setInterval(run, 60 * 60 * 1000).unref();
	},
};

export default internalNginxCheck;
