import type { User } from "src/api/backend";
import { describe, expect, it } from "vitest";
import { endOfLocalDay, isExpired, isIpOrNetwork, maxApiKeyPermissions, splitAllowedIps } from "./ApiKeys";

const user = (roles: string[], permissions: Record<string, string>) => ({ roles, permissions }) as unknown as User;

describe("maxApiKeyPermissions", () => {
	it("caps every section at the user's own level and treats unknown values as no access", () => {
		const max = maxApiKeyPermissions(
			user([], { visibility: "user", proxyHosts: "view", certificates: "manage", streams: "bogus" }),
		);
		expect(max).toEqual({
			visibility: "user",
			proxyHosts: "view",
			redirectionHosts: "hidden",
			deadHosts: "hidden",
			streams: "hidden",
			accessLists: "hidden",
			certificates: "manage",
		});
	});

	it("lets an admin manage every section, with the visibility of the permission row", () => {
		const max = maxApiKeyPermissions(user(["admin"], { visibility: "user", proxyHosts: "hidden" }));
		expect(max.proxyHosts).toBe("manage");
		expect(max.streams).toBe("manage");
		expect(max.visibility).toBe("user");
	});

	it("grants nothing while the user is unknown", () => {
		const max = maxApiKeyPermissions(undefined);
		expect(max.proxyHosts).toBe("hidden");
		expect(max.visibility).toBe("user");
	});
});

describe("allowed IPs", () => {
	it("splits on commas, spaces and lines and drops duplicates", () => {
		expect(splitAllowedIps(" 10.0.0.5, 10.0.0.0/24\n10.0.0.5 ;; fd00::1 ")).toEqual([
			"10.0.0.5",
			"10.0.0.0/24",
			"fd00::1",
		]);
		expect(splitAllowedIps("  ")).toEqual([]);
	});

	it.each(["10.0.0.5", "10.10.10.0/24", "0.0.0.0/0", "fd00::1", "2001:db8::/32", "::1"])("accepts %s", (entry) => {
		expect(isIpOrNetwork(entry)).toBe(true);
	});

	it.each(["10.0.0", "10.0.0.256", "10.0.0.5/33", "10.0.0.5/", "example.com", "fd00::1/129", "10.0.0.5/24/1", "1234"])(
		"refuses %s",
		(entry) => {
			expect(isIpOrNetwork(entry)).toBe(false);
		},
	);
});

describe("expiry", () => {
	it("ends at the last second of the chosen day in local time", () => {
		const seconds = endOfLocalDay("2027-01-31") as number;
		const date = new Date(seconds * 1000);
		expect([date.getFullYear(), date.getMonth(), date.getDate()]).toEqual([2027, 0, 31]);
		expect([date.getHours(), date.getMinutes(), date.getSeconds()]).toEqual([23, 59, 59]);
	});

	it("refuses dates that do not exist", () => {
		expect(endOfLocalDay("2027-02-31")).toBeNull();
		expect(endOfLocalDay("31.01.2027")).toBeNull();
	});

	it("knows an expired key from one without expiry", () => {
		expect(isExpired(null, 1000)).toBe(false);
		expect(isExpired(999, 1000)).toBe(true);
		expect(isExpired(1001, 1000)).toBe(false);
	});
});
