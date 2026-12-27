import {
	API_KEY_SECTIONS,
	type ApiKeyLevel,
	type ApiKeyPermissions,
	type ApiKeySection,
	type ApiKeyVisibility,
	type User,
} from "src/api/backend";
import { isAdmin } from "src/modules/Permissions";

/** Weakest first: a key may get every level up to its owner's */
export const API_KEY_LEVELS: ApiKeyLevel[] = ["hidden", "view", "manage"];

/** Message ids of the section names, as used in the menu */
export const API_KEY_SECTION_LABELS: Record<ApiKeySection, string> = {
	proxyHosts: "proxy-hosts",
	redirectionHosts: "redirection-hosts",
	deadHosts: "dead-hosts",
	streams: "streams",
	accessLists: "access-lists",
	certificates: "certificates",
};

export const noApiKeyPermissions = (): ApiKeyPermissions => ({
	visibility: "user",
	proxyHosts: "hidden",
	redirectionHosts: "hidden",
	deadHosts: "hidden",
	streams: "hidden",
	accessLists: "hidden",
	certificates: "hidden",
});

const asLevel = (value: unknown): ApiKeyLevel =>
	API_KEY_LEVELS.includes(value as ApiKeyLevel) ? (value as ApiKeyLevel) : "hidden";

/**
 * The most a key of this user can get. Mirrors the backend (lib/api-key.js), which
 * refuses anything above it: admins manage every section, visibility always comes
 * from the permission row.
 */
export const maxApiKeyPermissions = (user: User | undefined): ApiKeyPermissions => {
	const admin = isAdmin(user?.roles);
	const result = noApiKeyPermissions();
	result.visibility = user?.permissions?.visibility === "all" ? "all" : "user";
	for (const section of API_KEY_SECTIONS) {
		result[section] = admin ? "manage" : asLevel(user?.permissions?.[section]);
	}
	return result;
};

export const levelAllowed = (level: ApiKeyLevel, max: ApiKeyLevel): boolean =>
	API_KEY_LEVELS.indexOf(level) <= API_KEY_LEVELS.indexOf(max);

export const visibilityAllowed = (visibility: ApiKeyVisibility, max: ApiKeyVisibility): boolean =>
	visibility === "user" || max === "all";

/** The sections a key has any right for, in display order */
export const grantedSections = (permissions: ApiKeyPermissions): ApiKeySection[] =>
	API_KEY_SECTIONS.filter((section) => asLevel(permissions?.[section]) !== "hidden");

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

/** Rough check to catch typos early; the backend decides (net.isIP). */
export const isIpOrNetwork = (entry: string): boolean => {
	const [address, prefix, ...rest] = entry.split("/");
	if (rest.length) return false;
	const v4 = IPV4.test(address);
	const v6 = !v4 && address.includes(":") && /^[0-9a-f:.]+$/i.test(address) && address.length <= 45;
	if (!v4 && !v6) return false;
	if (prefix === undefined) return true;
	return /^\d{1,3}$/.test(prefix) && Number(prefix) <= (v4 ? 32 : 128);
};

/** "10.0.0.5, 192.168.1.0/24" (commas, spaces or lines) → unique entries */
export const splitAllowedIps = (input: string): string[] => [
	...new Set(
		input
			.split(/[\s,;]+/)
			.map((entry) => entry.trim())
			.filter(Boolean),
	),
];

/** "2027-01-31" from a date field → Unix seconds of that day's end in local time, null when unreadable */
export const endOfLocalDay = (isoDate: string): number | null => {
	const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(isoDate);
	if (!match) return null;
	const [year, month, day] = match.slice(1).map(Number);
	const date = new Date(year, month - 1, day, 23, 59, 59);
	// new Date() rolls 31 February over into March instead of failing
	if (date.getMonth() !== month - 1 || date.getDate() !== day) return null;
	return Math.floor(date.getTime() / 1000);
};

/** Today as the value of a date field, in local time */
export const localToday = (now = new Date()): string => {
	const pad = (n: number) => String(n).padStart(2, "0");
	return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
};

export const isExpired = (expiresOn: number | null, now = Date.now() / 1000): boolean =>
	expiresOn !== null && expiresOn <= now;
