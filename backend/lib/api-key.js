// Pure rules of the API keys: format, hash, permission maths, IP binding and
// the paths a key can reach. No database access here (see internal/api-key.js).

import crypto from "node:crypto";
import net from "node:net";

const KEY_PREFIX = "fgk_";
// 32 random bytes, base64url
const KEY_PATTERN = /^fgk_[A-Za-z0-9_-]{43}$/;

const LEVELS = ["hidden", "view", "manage"];
const VISIBILITIES = ["user", "all"];

// Everything a key can be given rights for, with the API path that serves it.
// Any other path is refused for keys, also routes that are added later.
const SECTION_PATHS = {
	proxy_hosts: "/nginx/proxy-hosts",
	redirection_hosts: "/nginx/redirection-hosts",
	dead_hosts: "/nginx/dead-hosts",
	streams: "/nginx/streams",
	access_lists: "/nginx/access-lists",
	certificates: "/nginx/certificates",
};
const SECTIONS = Object.keys(SECTION_PATHS);

export const isApiKey = (token) => typeof token === "string" && token.startsWith(KEY_PREFIX);

export const isWellFormedApiKey = (token) => typeof token === "string" && KEY_PATTERN.test(token);

export const generateApiKey = () => KEY_PREFIX + crypto.randomBytes(32).toString("base64url");

// A plain SHA-256 is enough: the key is 256 bits of randomness, not a password.
export const hashApiKey = (key) => crypto.createHash("sha256").update(key).digest("hex");

const lower = (order, a, b) => order[Math.max(0, Math.min(order.indexOf(a), order.indexOf(b)))];

/**
 * What the owner may do at most. Admins pass every section check through their
 * role, whatever their permission row says; visibility always comes from the row.
 */
export const ownerPermissions = (user) => {
	const isAdmin = Array.isArray(user.roles) && user.roles.includes("admin");
	const own = user.permissions || {};
	const result = { visibility: own.visibility === "all" ? "all" : "user" };
	for (const section of SECTIONS) {
		result[section] = isAdmin ? "manage" : LEVELS.includes(own[section]) ? own[section] : "hidden";
	}
	return result;
};

/**
 * The weaker of both sides for every section. Missing or unknown values count as no access.
 */
export const intersectPermissions = (owner, key) => {
	const result = { visibility: lower(VISIBILITIES, owner?.visibility, key?.visibility) };
	for (const section of SECTIONS) {
		result[section] = lower(LEVELS, owner?.[section], key?.[section]);
	}
	return result;
};

/** "10.0.0.5" or "10.0.0.0/24" (v4 or v6) → { address, prefix, family }, null when invalid */
const parseNetwork = (entry) => {
	if (typeof entry !== "string") return null;
	const [address, prefix, ...rest] = entry.trim().split("/");
	const version = net.isIP(address);
	if (!version || rest.length || address.includes("%")) return null;
	// Clients are compared as IPv4: "::ffff:10.0.0.5" would never match
	if (normalizeIp(address) !== address) return null;
	const max = version === 4 ? 32 : 128;
	if (prefix !== undefined && !(/^\d{1,3}$/.test(prefix) && Number(prefix) <= max)) return null;
	return { address, prefix: prefix === undefined ? max : Number(prefix), family: `ipv${version}` };
};

export const isValidNetwork = (entry) => parseNetwork(entry) !== null;

/** No entries = no binding. An unreadable list or address refuses the request. */
export const ipAllowed = (allowedIps, ip) => {
	if (!Array.isArray(allowedIps)) return false;
	if (allowedIps.length === 0) return true;
	const address = normalizeIp(ip);
	const version = net.isIP(address);
	if (!version) return false;
	const list = new net.BlockList();
	for (const entry of allowedIps) {
		const network = parseNetwork(entry);
		if (!network) return false;
		list.addSubnet(network.address, network.prefix, network.family);
	}
	return list.check(address, `ipv${version}`);
};

/** IPv4-mapped IPv6 ("::ffff:10.0.0.5") is the IPv4 address */
export const normalizeIp = (ip) => {
	if (typeof ip !== "string") return "";
	return ip.toLowerCase().startsWith("::ffff:") && net.isIPv4(ip.slice(7)) ? ip.slice(7) : ip;
};

/**
 * Default deny: a key reaches the six sections, its own description (GET /tokens),
 * the API schema and the health check. Nothing else, whoever owns it.
 */
export const pathAllowedForApiKey = (method, path) => {
	const clean = path.replace(/^\/api(?=\/|$)/, "");
	if (method === "GET" && ["", "/", "/tokens", "/tokens/", "/schema", "/schema/"].includes(clean)) return true;
	return Object.values(SECTION_PATHS).some((prefix) => clean === prefix || clean.startsWith(`${prefix}/`));
};

export { SECTIONS };
