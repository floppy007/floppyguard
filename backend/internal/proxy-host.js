import _ from "lodash";
import errs from "../lib/error.js";
import { castJsonIfNeed } from "../lib/helpers.js";
import utils from "../lib/utils.js";
import { global as logger } from "../logger.js";
import proxyHostModel from "../models/proxy_host.js";
import internalAuditLog from "./audit-log.js";
import internalCertificate from "./certificate.js";
import cloudflareDns from "./cloudflare-dns.js";
import { sanitizeGeoMeta } from "./geo-filter.js";
import internalHost from "./host.js";
import internalNginx from "./nginx.js";

const omissions = () => {
	return ["is_deleted", "owner.is_deleted"];
};

const internalProxyHost = {
	/**
	 * @param   {Access}  access
	 * @param   {Object}  data
	 * @returns {Promise}
	 */
	create: (access, data) => {
		let thisData = data;
		if (thisData.certificate_id !== undefined) {
			thisData.certificate_id = internalHost.normalizeCertificateId(thisData.certificate_id);
		}
		const createCertificate = thisData.certificate_id === "new";

		if (createCertificate) {
			delete thisData.certificate_id;
		}

		if (thisData.meta !== undefined) {
			thisData.meta = sanitizeGeoMeta(cloudflareDns.sanitizeMeta(thisData.meta, undefined));
		}

		return access
			.can("proxy_hosts:create", thisData)
			.then(() => internalHost.assertAdvancedConfigAllowed(access, thisData, null))
			.then(() => internalNginx.assertSafeHostFields("proxy_host", thisData))
			.then(() => internalHost.assertCertificateAccess(access, thisData.certificate_id))
			.then(() => internalHost.assertAccessListAccess(access, thisData.access_list_id))
			.then(() => internalHost.assertHostnamesFree(thisData.domain_names))
			.then(() => {
				// At this point the domains should have been checked
				thisData.owner_user_id = access.token.getUserId(1);
				thisData = internalHost.cleanSslHstsData(thisData);

				// Fix for db field not having a default value
				// for this optional field.
				if (typeof thisData.advanced_config === "undefined") {
					thisData.advanced_config = "";
				}

				return proxyHostModel.query().insertAndFetch(thisData).then(utils.omitRow(omissions()));
			})
			.then((row) => {
				if (createCertificate) {
					return internalHost
						.whileIssuing("proxy_host", row.id, () =>
							internalProxyHost.issueCertificateForNewHost(access, row, data),
						)
						.then((issued) => {
							_.assign(thisData, issued.patch);
							return issued.row;
						});
				}
				return row;
			})
			.then((row) => {
				// re-fetch with cert
				return internalProxyHost.get(access, {
					id: row.id,
					expand: ["certificate", "owner", "access_list.[clients,items]"],
				});
			})
			.then((row) => {
				// Configure nginx; carry its nginx_online/nginx_err meta into the
				// Cloudflare sync so the sync's patch does not overwrite it (mirrors update()).
				return internalNginx.configure(proxyHostModel, "proxy_host", row).then(async (new_meta) => {
					row.meta = new_meta;
					const actor = await cloudflareDns.resolveActor(access);
					return cloudflareDns.syncProxyHost(row, actor);
				});
			})
			.then((row) => {
				// Audit log
				thisData.meta = _.assign({}, thisData.meta || {}, row.meta);

				// Add to audit log
				return internalAuditLog
					.add(access, {
						action: "created",
						object_type: "proxy-host",
						object_id: row.id,
						meta: thisData,
					})
					.then(() => {
						return row;
					});
			});
	},

	/**
	 * Neuer Host mit "neues Zertifikat": erst die Cloudflare-Records anlegen (sofern eingeschaltet), dann das
	 * Zertifikat holen und verknüpfen. Scheitert das Zertifikat, wird der Host vollständig zurückgenommen: seine
	 * nginx-Konfiguration (die certificate.create() beim Wiedereinschalten der betroffenen Hosts schreiben kann),
	 * die Datenbankzeile und die in diesem Lauf NEU angelegten Cloudflare-Records. Von Hand angelegte Records,
	 * die nur übernommen wurden, bekommen ihren vorherigen Stand zurück. Ein Cloudflare-Fehler allein bricht nicht ab (die Domain kann
	 * woanders verwaltet werden und trotzdem hierher zeigen); er wird der Zertifikats-Fehlermeldung angehängt.
	 *
	 * @param {Access} access
	 * @param {Object} row       der eben angelegte Host (noch ohne nginx-Konfiguration)
	 * @param {Object} thisData  die Anfragedaten (domain_names, meta, SSL-Optionen)
	 * @returns {Promise<{row: Object, patch: Object}>} patch: Zertifikat und SSL-Optionen, wie gespeichert
	 */
	issueCertificateForNewHost: async (access, row, thisData) => {
		let current = row;
		let actor = null;
		let dnsError = null;
		const created = {};
		const adopted = [];
		try {
			const dnsConfig = row.meta?.cloudflare_dns || row.meta?.cloudflareDns;
			if (dnsConfig?.enabled) {
				actor = await cloudflareDns.resolveActor(access);
				current = await cloudflareDns.syncProxyHost(row, actor, { created, adopted });
				const synced = current.meta?.cloudflare_dns || current.meta?.cloudflareDns;
				if (synced?.status === "error") dnsError = synced.error;
			}
			const cert = await internalCertificate.createQuickCertificate(access, {
				domain_names: thisData.domain_names,
				meta: thisData.meta,
			});
			// link the new cert; the single re-fetch/configure in create() picks it up
			const patch = internalHost.newCertificatePatch(thisData, cert.id);
			await proxyHostModel.query().where({ id: row.id }).patch(patch);
			return { row: current, patch };
		} catch (err) {
			await internalProxyHost.rollbackNewHost(access, row, actor, created, adopted);
			logger.warn(
				`Proxy host #${row.id} (${(thisData.domain_names || []).join(", ")}) was not created: ${err.message}`,
			);
			if (dnsError && err instanceof errs.ValidationError) {
				throw new errs.ValidationError(`${err.message} (Cloudflare DNS: ${dnsError})`, err);
			}
			throw err;
		}
	},

	/**
	 * Rücknahme eines gescheiterten Anlegens samt der dabei angelegten Cloudflare-Records; ein Fehler beim
	 * Aufräumen verdeckt den eigentlichen Fehler nicht.
	 */
	rollbackNewHost: async (access, row, actor, created, adopted) => {
		await internalNginx.removeNewHost(proxyHostModel, "proxy_host", row);
		try {
			const who = actor || (await cloudflareDns.resolveActor(access));
			await cloudflareDns.removeCreatedRecords(row, who, created);
			await cloudflareDns.restoreAdoptedRecords(row, who, adopted);
		} catch (cleanupErr) {
			logger.warn(`Proxy host #${row.id}: Cloudflare cleanup after a failed create: ${cleanupErr.message}`);
		}
	},

	/**
	 * @param  {Access}  access
	 * @param  {Object}  data
	 * @param  {Number}  data.id
	 * @return {Promise}
	 */
	update: (access, data) => {
		let thisData = data;
		let dnsBefore = null;
		if (thisData.certificate_id !== undefined) {
			thisData.certificate_id = internalHost.normalizeCertificateId(thisData.certificate_id);
		}
		const createCertificate = thisData.certificate_id === "new";

		if (createCertificate) {
			delete thisData.certificate_id;
		}

		return access
			.can("proxy_hosts:update", thisData.id)
			.then(() => internalHost.assertNotIssuing("proxy_host", thisData.id))
			.then(() => internalNginx.assertSafeHostFields("proxy_host", thisData))
			.then(() => internalHost.assertHostnamesFree(thisData.domain_names, "proxy", thisData.id))
			.then(() => {
				return internalProxyHost.get(access, { id: thisData.id });
			})
			.then(async (row) => {
				dnsBefore = cloudflareDns.dnsInputs(row);
				await internalHost.assertAdvancedConfigAllowed(access, thisData, row);
				return row;
			})
			.then((row) => {
				if (row.id !== thisData.id) {
					// Sanity check that something crazy hasn't happened
					throw new errs.InternalValidationError(
						`Proxy Host could not be updated, IDs do not match: ${row.id} !== ${thisData.id}`,
					);
				}

				if (data.meta !== undefined) {
					data.meta = sanitizeGeoMeta(cloudflareDns.sanitizeMeta(data.meta, row.meta));
				}

				if (createCertificate) {
					return internalCertificate
						.createQuickCertificate(access, {
							domain_names: thisData.domain_names || row.domain_names,
							meta: _.assign({}, row.meta, thisData.meta),
						})
						.then((cert) => {
							// update host with cert id
							thisData.certificate_id = cert.id;
						})
						.then(() => {
							return row;
						});
				}
				const checks = [];
				if (thisData.certificate_id !== undefined && thisData.certificate_id !== row.certificate_id) {
					checks.push(internalHost.assertCertificateAccess(access, thisData.certificate_id));
				}
				if (thisData.access_list_id !== undefined && thisData.access_list_id !== row.access_list_id) {
					checks.push(internalHost.assertAccessListAccess(access, thisData.access_list_id));
				}
				return Promise.all(checks).then(() => row);
			})
			.then((row) => {
				// Add domain_names to the data in case it isn't there, so that the audit log renders correctly. The order is important here.
				thisData = _.assign(
					{},
					{
						domain_names: row.domain_names,
					},
					data,
				);

				thisData = internalHost.cleanSslHstsData(thisData, row);

				return proxyHostModel
					.query()
					.where({ id: thisData.id })
					.patch(thisData)
					.then(() =>
						// Add to audit log
						internalAuditLog.add(access, {
							action: "updated",
							object_type: "proxy-host",
							object_id: row.id,
							meta: thisData,
						}),
					);
			})
			.then(() => {
				return internalProxyHost
					.get(access, {
						id: thisData.id,
						expand: ["owner", "certificate", "access_list.[clients,items]"],
					})
					.then((row) => {
						if (!row.enabled) {
							// No need to add nginx config if host is disabled, but DNS that was
							// switched off is still removed at Cloudflare
							if (cloudflareDns.dnsInputs(row).config?.enabled !== false) return row;
							return cloudflareDns
								.resolveActor(access)
								.then((actor) => cloudflareDns.syncProxyHost(row, actor))
								.then((synced) => _.omit(internalHost.cleanRowCertificateMeta(synced), omissions()));
						}
						// Configure nginx
						return internalNginx.configure(proxyHostModel, "proxy_host", row).then(async (new_meta) => {
							row.meta = new_meta;
							const actor = await cloudflareDns.resolveActor(access);
							const dnsUnchanged = _.isEqual(cloudflareDns.dnsInputs(row), dnsBefore);
							return cloudflareDns.syncProxyHost(row, actor, { dnsUnchanged }).then((syncedRow) => {
								return _.omit(internalHost.cleanRowCertificateMeta(syncedRow), omissions());
							});
						});
					});
			});
	},

	/**
	 * @param  {Access}   access
	 * @param  {Object}   data
	 * @param  {Number}   data.id
	 * @param  {Array}    [data.expand]
	 * @param  {Array}    [data.omit]
	 * @return {Promise}
	 */
	get: (access, data) => {
		const thisData = data || {};
		return access
			.can("proxy_hosts:get", thisData.id)
			.then((access_data) => {
				const query = proxyHostModel
					.query()
					.where("is_deleted", 0)
					.andWhere("id", thisData.id)
					.allowGraph(proxyHostModel.defaultAllowGraph)
					.first();

				if (access_data.permission_visibility !== "all") {
					query.andWhere("owner_user_id", access.token.getUserId(1));
				}

				if (typeof thisData.expand !== "undefined" && thisData.expand !== null) {
					query.withGraphFetched(`[${thisData.expand.join(", ")}]`);
				}

				return query.then(utils.omitRow(omissions()));
			})
			.then((row) => {
				if (!row?.id) {
					throw new errs.ItemNotFoundError(thisData.id);
				}
				const thisRow = internalHost.cleanRowAccessListPasswords(internalHost.cleanRowCertificateMeta(row));
				// Custom omissions
				if (typeof thisData.omit !== "undefined" && thisData.omit !== null) {
					return _.omit(row, thisData.omit);
				}
				return thisRow;
			});
	},

	/**
	 * @param {Access}  access
	 * @param {Object}  data
	 * @param {Number}  data.id
	 * @param {String}  [data.reason]
	 * @returns {Promise}
	 */
	delete: (access, data) => {
		return access
			.can("proxy_hosts:delete", data.id)
			.then(() => internalHost.assertNotIssuing("proxy_host", data.id))
			.then(() => {
				return internalProxyHost.get(access, { id: data.id });
			})
			.then((row) => {
				if (!row?.id) {
					throw new errs.ItemNotFoundError(data.id);
				}

				return proxyHostModel
					.query()
					.where("id", row.id)
					.patch({
						is_deleted: 1,
					})
					.then(() => {
						// Delete Nginx Config
						return internalNginx.deleteConfig("proxy_host", row).then(() => {
							return internalNginx.reload();
						});
					})
					.then(async () => {
						// Von FloppyGuard angelegte Cloudflare-Records mit entfernen
						const actor = await cloudflareDns.resolveActor(access);
						return cloudflareDns.removeProxyHost(row, actor);
					})
					.then(() => {
						// Add to audit log
						return internalAuditLog.add(access, {
							action: "deleted",
							object_type: "proxy-host",
							object_id: row.id,
							meta: _.omit(row, omissions()),
						});
					});
			})
			.then(() => {
				return true;
			});
	},

	/**
	 * @param {Access}  access
	 * @param {Object}  data
	 * @param {Number}  data.id
	 * @param {String}  [data.reason]
	 * @returns {Promise}
	 */
	enable: (access, data) => {
		return access
			.can("proxy_hosts:update", data.id)
			.then(() => internalHost.assertNotIssuing("proxy_host", data.id))
			.then(() => {
				return internalProxyHost.get(access, {
					id: data.id,
					expand: ["certificate", "owner", "access_list.[clients,items]"],
				});
			})
			.then((row) => {
				if (!row?.id) {
					throw new errs.ItemNotFoundError(data.id);
				}
				if (row.enabled) {
					throw new errs.ValidationError("Host is already enabled");
				}

				row.enabled = 1;

				return proxyHostModel
					.query()
					.where("id", row.id)
					.patch({
						enabled: 1,
					})
					.then(() => {
						// Configure nginx
						return internalNginx.configure(proxyHostModel, "proxy_host", row);
					})
					.then(() => {
						// Add to audit log
						return internalAuditLog.add(access, {
							action: "enabled",
							object_type: "proxy-host",
							object_id: row.id,
							meta: _.omit(row, omissions()),
						});
					});
			})
			.then(() => {
				return true;
			});
	},

	/**
	 * @param {Access}  access
	 * @param {Object}  data
	 * @param {Number}  data.id
	 * @param {String}  [data.reason]
	 * @returns {Promise}
	 */
	disable: (access, data) => {
		return access
			.can("proxy_hosts:update", data.id)
			.then(() => internalHost.assertNotIssuing("proxy_host", data.id))
			.then(() => {
				return internalProxyHost.get(access, { id: data.id });
			})
			.then((row) => {
				if (!row?.id) {
					throw new errs.ItemNotFoundError(data.id);
				}
				if (!row.enabled) {
					throw new errs.ValidationError("Host is already disabled");
				}

				row.enabled = 0;

				return proxyHostModel
					.query()
					.where("id", row.id)
					.patch({
						enabled: 0,
					})
					.then(() => {
						// Delete Nginx Config
						return internalNginx.deleteConfig("proxy_host", row).then(() => {
							return internalNginx.reload();
						});
					})
					.then(() => {
						// Add to audit log
						return internalAuditLog.add(access, {
							action: "disabled",
							object_type: "proxy-host",
							object_id: row.id,
							meta: _.omit(row, omissions()),
						});
					});
			})
			.then(() => {
				return true;
			});
	},

	/**
	 * All Hosts
	 *
	 * @param   {Access}  access
	 * @param   {Array}   [expand]
	 * @param   {String}  [search_query]
	 * @returns {Promise}
	 */
	getAll: async (access, expand, searchQuery) => {
		const accessData = await access.can("proxy_hosts:list");

		const query = proxyHostModel
			.query()
			.where("is_deleted", 0)
			.groupBy("id")
			.allowGraph(proxyHostModel.defaultAllowGraph)
			.orderBy(castJsonIfNeed("domain_names"), "ASC");

		if (accessData.permission_visibility !== "all") {
			query.andWhere("owner_user_id", access.token.getUserId(1));
		}

		// Query is used for searching
		if (typeof searchQuery === "string" && searchQuery.length > 0) {
			query.where(function () {
				this.where(castJsonIfNeed("domain_names"), "like", `%${searchQuery}%`);
			});
		}

		if (typeof expand !== "undefined" && expand !== null) {
			query.withGraphFetched(`[${expand.join(", ")}]`);
		}

		const rows = await query.then(utils.omitRows(omissions()));
		for (const row of rows) internalHost.cleanRowAccessListPasswords(row);
		if (typeof expand !== "undefined" && expand !== null && expand.indexOf("certificate") !== -1) {
			return internalHost.cleanAllRowsCertificateMeta(rows);
		}
		return rows;
	},

	/**
	 * Report use
	 *
	 * @param   {Number}  user_id
	 * @param   {String}  visibility
	 * @returns {Promise}
	 */
	getCount: (user_id, visibility) => {
		const query = proxyHostModel.query().count("id as count").where("is_deleted", 0);

		if (visibility !== "all") {
			query.andWhere("owner_user_id", user_id);
		}

		return query.first().then((row) => {
			return Number.parseInt(row.count, 10);
		});
	},
};

export default internalProxyHost;
