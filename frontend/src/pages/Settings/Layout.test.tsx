import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

// Each pane is a marker: the test is about which ones are rendered at all
const pane = (name: string) => ({ default: () => <div data-testid={`pane-${name}`} /> });
vi.mock("./ApiKeys", () => pane("api-keys"));
vi.mock("./ApplicationUpdate", () => pane("application-update"));
vi.mock("./Cloudflare", () => pane("cloudflare"));
vi.mock("./DefaultSite", () => pane("default-site"));
vi.mock("./GeoFilter", () => pane("geo-filter"));
vi.mock("./Notifications", () => pane("notifications"));
vi.mock("./SsoSettings", () => pane("sso"));

const { default: Layout } = await import("./Layout");

const tabs = () => screen.getAllByRole("link").map((link) => link.getAttribute("href"));
const panes = () => [...document.querySelectorAll("[data-testid^='pane-']")].map((el) => el.getAttribute("data-testid"));

describe("Settings tabs", () => {
	afterEach(() => {
		cleanup();
		window.location.hash = "";
	});

	it("shows a user without admin rights only the API keys tab", () => {
		render(<Layout isAdmin={false} />);
		expect(tabs()).toEqual(["#api-keys"]);
		expect(panes()).toEqual(["pane-api-keys"]);
	});

	it.each(["sso", "default-site", "cloudflare", "application-update", "nonsense"])(
		"never renders an admin pane for a non-admin who opens /settings#%s",
		(hash) => {
			window.location.hash = `#${hash}`;
			render(<Layout isAdmin={false} />);
			expect(panes()).toEqual(["pane-api-keys"]);
		},
	);

	it("shows an admin every tab, the default site first", () => {
		render(<Layout isAdmin />);
		expect(tabs()).toEqual([
			"#default-site",
			"#sso",
			"#geo-filter",
			"#cloudflare",
			"#notifications",
			"#api-keys",
			"#application-update",
		]);
		expect(panes()).toEqual(["pane-default-site"]);
	});

	it("opens the tab named in the address for an admin and switches on click", () => {
		window.location.hash = "#api-keys";
		render(<Layout isAdmin />);
		expect(panes()).toEqual(["pane-api-keys"]);
		fireEvent.click(screen.getByRole("link", { name: /SSO/ }));
		expect(panes()).toEqual(["pane-sso"]);
	});
});
