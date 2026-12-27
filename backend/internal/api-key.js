import {
	generateApiKey,
	hashApiKey,
	intersectPermissions,
	ipAllowed,
	isValidNetwork,
	isWellFormedApiKey,
	normalizeIp,
	ownerPermissions,
	SECTIONS,
} from "../lib/api-key.js";
import errs from "../lib/error.js";
import { global as logger } from "../logger.js";
import apiKeyModel from "../models/api_key.js";
import userModel from "../models/user.js";
import internalAuditLog from "./audit-log.js";

const MAX_KEYS_PER_USER = 50;
// A busy client would otherwise write to the database on every request.
const LAST_USED_STEP_SECONDS = 60;

const now = () => Math.floor(Date.now() / 1000);

/**
 * The only shape that leaves the backend: never the hash. With the owner loaded,
 * the rights are the ones that work right now, not the ones once chosen.
 */
const publicKey = (row) => ({
	id: row.id,
	name: row.name,
	key_prefix: row.key_prefix,
	permissions: row.owner ? intersectPermissions(ownerPermissions(row.owner), row.permissions) : row.permissions,
	allowed_ips: row.allowed_ips,
	created_on: row.created_on,
	expires_on: row.expires_on ?? null,
	last_used_on: row.last_used_on ?? null,
	last_used_ip: row.last_used_ip ?? null,
	user_id: row.user_id,
	...(row.owner
		? {
				owner: { id: row.owner.id, name: row.owner.name, email: row.owner.email },
				owner_active: !row.owner.is_deleted && !row.owner.is_disabled,
			}
		: {}),
});

const internalApiKey = {
	/** The logged-in user with roles and permissions. Keys cannot manage keys. */
	_sessionUser: async (access) => {
		const userId = access.token.getUserId(0);
		if (!userId || access.apiKey) {
			throw new errs.PermissionError("Permission Denied");
		}
		// Same check as every other user route: valid session, account active
		await access.can("users:get", userId);
		const user = await userModel.findActive(userId);
		if (!user) {
			throw new errs.UnauthorizedError("Invalid token");
		}
		return { user, isAdmin: user.roles.includes("admin") };
	},

	/**
	 * Active and expired keys: the own ones, for admins those of every user.
	 * @param {Access} access
	 */
	getAll: async (access) => {
		const { user, isAdmin } = await internalApiKey._sessionUser(access);
		const query = apiKeyModel.query().whereNull("revoked_on").orderBy("id", "DESC").withGraphFetched("[owner.[permissions]]");
		if (!isAdmin) {
			query.where("user_id", user.id);
		}
		return (await query).map(publicKey);
	},

	/**
	 * @param   {Access} access
	 * @param   {Object} data    validated by the POST /api-keys schema
	 * @returns {Promise<Object>} the new key; `key` is only part of this one answer
	 */
	create: async (access, data) => {
		const { user } = await internalApiKey._sessionUser(access);

		const name = data.name.trim();
		if (!name) {
			throw new errs.ValidationError("Name is required");
		}

		const own = ownerPermissions(user);
		const wanted = { visibility: data.permissions.visibility ?? "user" };
		for (const section of SECTIONS) {
			wanted[section] = data.permissions[section] ?? "hidden";
		}
		const possible = intersectPermissions(own, wanted);
		if (possible.visibility !== wanted.visibility) {
			throw new errs.ValidationError("The key cannot see more than you do (visibility)");
		}
		const tooHigh = SECTIONS.find((s) => possible[s] !== wanted[s]);
		if (tooHigh) {
			throw new errs.ValidationError(`The key cannot have more rights than you do (${tooHigh})`);
		}
		if (SECTIONS.every((s) => wanted[s] === "hidden")) {
			throw new errs.ValidationError("Choose at least one section the key may access");
		}

		const expiresOn = data.expires_on ?? null;
		if (expiresOn !== null && expiresOn <= now()) {
			throw new errs.ValidationError("The expiry date must be in the future");
		}

		const allowedIps = [...new Set((data.allowed_ips || []).map((entry) => entry.trim()))];
		const badIp = allowedIps.find((entry) => !isValidNetwork(entry));
		if (badIp !== undefined) {
			throw new errs.ValidationError(`Not a valid IP address or network: ${badIp}`);
		}

		const { count } = await apiKeyModel
			.query()
			.where("user_id", user.id)
			.whereNull("revoked_on")
			.count("id as count")
			.first();
		if (Number(count) >= MAX_KEYS_PER_USER) {
			throw new errs.ValidationError(`At most ${MAX_KEYS_PER_USER} API keys per user`);
		}

		const key = generateApiKey();
		// One transaction: a key without its audit entry would be active, and its owner
		// would only see an error instead of the key
		return apiKeyModel.transaction(async (trx) => {
			const row = await apiKeyModel.query(trx).insertAndFetch({
				user_id: user.id,
				name,
				key_prefix: key.slice(0, 10),
				key_hash: hashApiKey(key),
				permissions: wanted,
				allowed_ips: allowedIps,
				expires_on: expiresOn,
			});
			await internalAuditLog.add(
				access,
				{ action: "created", object_type: "api-key", object_id: row.id, meta: publicKey(row) },
				trx,
			);
			return { ...publicKey(row), key };
		});
	},

	/**
	 * Own keys; admins can revoke every key.
	 * @param {Access} access
	 * @param {number} id
	 */
	revoke: async (access, id) => {
		const { user, isAdmin } = await internalApiKey._sessionUser(access);
		const query = apiKeyModel.query().where("id", id).whereNull("revoked_on").first();
		if (!isAdmin) {
			query.where("user_id", user.id);
		}
		const row = await query;
		if (!row) {
			throw new errs.ItemNotFoundError(id);
		}
		return apiKeyModel.transaction(async (trx) => {
			const changed = await apiKeyModel
				.query(trx)
				.where("id", row.id)
				.whereNull("revoked_on")
				.patch({ revoked_on: now() });
			if (!changed) {
				throw new errs.ItemNotFoundError(id);
			}
			await internalAuditLog.add(
				access,
				{ action: "deleted", object_type: "api-key", object_id: row.id, meta: publicKey(row) },
				trx,
			);
			return true;
		});
	},

	/**
	 * Checks a presented key and records its use.
	 * @param   {string} key
	 * @param   {string} ip  client address (req.ip)
	 * @returns {Promise<{row: ApiKey, user: User, permissions: Object}>}
	 */
	authenticate: async (key, ip) => {
		const row = isWellFormedApiKey(key)
			? await apiKeyModel.query().where("key_hash", hashApiKey(key)).first()
			: null;
		if (!row) {
			throw new errs.AuthError("Invalid API key");
		}
		// The caller learns no more than needed, the journal says which key and why
		const refuse = (reason, message = "Invalid API key") => {
			logger.warn(`API key #${row.id} refused: ${reason}`);
			throw new errs.AuthError(message);
		};
		if (row.revoked_on) {
			refuse("revoked");
		}
		if (row.expires_on !== null && row.expires_on <= now()) {
			refuse("expired", "API key has expired");
		}
		const address = normalizeIp(ip);
		if (!ipAllowed(row.allowed_ips, address)) {
			refuse(`not allowed from ${address || "unknown address"}`, "API key is not allowed from this address");
		}
		const user = await userModel.findActive(row.user_id);
		if (!user) {
			refuse("owner disabled or deleted");
		}

		if (row.last_used_ip !== address || now() - (row.last_used_on || 0) >= LAST_USED_STEP_SECONDS) {
			await apiKeyModel
				.query()
				.where("id", row.id)
				.patch({ last_used_on: now(), last_used_ip: address })
				.catch((err) => logger.warn(`API key #${row.id}: last use not saved: ${err.message}`));
		}

		// Evaluated on every request, so a key never outlives rights its owner has lost
		return { row, user, permissions: intersectPermissions(ownerPermissions(user), row.permissions) };
	},
};

export default internalApiKey;
