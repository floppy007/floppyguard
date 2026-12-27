import * as api from "./base";

export type ApiKeyLevel = "hidden" | "view" | "manage";
export type ApiKeyVisibility = "user" | "all";

export const API_KEY_SECTIONS = [
	"proxyHosts",
	"redirectionHosts",
	"deadHosts",
	"streams",
	"accessLists",
	"certificates",
] as const;
export type ApiKeySection = (typeof API_KEY_SECTIONS)[number];

export type ApiKeyPermissions = Record<ApiKeySection, ApiKeyLevel> & { visibility: ApiKeyVisibility };

export interface ApiKey {
	id: number;
	name: string;
	/** First characters of the key, to recognise it. Never the key itself. */
	keyPrefix: string;
	/** In lists: what the key can do right now, limited by its owner's current rights */
	permissions: ApiKeyPermissions;
	allowedIps: string[];
	/** Unix seconds */
	createdOn: number;
	expiresOn: number | null;
	lastUsedOn: number | null;
	lastUsedIp: string | null;
	userId: number;
	owner?: { id: number; name: string; email: string };
	/** False: the owner is disabled or deleted, the key does not work */
	ownerActive?: boolean;
}

export interface NewApiKey {
	name: string;
	permissions: ApiKeyPermissions;
	/** Unix seconds, null: no expiry */
	expiresOn: number | null;
	allowedIps: string[];
}

/** The answer to creating a key: the only place the key itself ever appears. */
export interface CreatedApiKey extends ApiKey {
	key: string;
}

export async function getApiKeys(): Promise<ApiKey[]> {
	return await api.get({ url: "/api-keys" });
}

export async function createApiKey(data: NewApiKey): Promise<CreatedApiKey> {
	return await api.post({ url: "/api-keys", data });
}

export async function revokeApiKey(id: number): Promise<boolean> {
	return await api.del({ url: `/api-keys/${id}` });
}
