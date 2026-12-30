import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import EasyModal from "ez-modal-react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({ getUser: vi.fn(), createApiKey: vi.fn() }));
vi.mock("src/api/backend", async (importOriginal) => ({
	...(await importOriginal<typeof import("src/api/backend")>()),
	...api,
}));

const clipboard = vi.hoisted(() => ({ copyText: vi.fn() }));
vi.mock("src/modules/clipboard", () => clipboard);

const { showApiKeyModal } = await import("./ApiKeyModal");

const KEY = "fgk_Zx81kQ0aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4";

const plainUser = {
	id: 2,
	roles: [],
	permissions: {
		visibility: "user",
		proxyHosts: "view",
		redirectionHosts: "hidden",
		deadHosts: "hidden",
		streams: "hidden",
		accessLists: "view",
		certificates: "manage",
	},
};
const admin = { id: 1, roles: ["admin"], permissions: { ...plainUser.permissions, visibility: "all" } };

let queryClient: QueryClient;

const open = async (me: unknown) => {
	api.getUser.mockResolvedValue(me);
	queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
	render(
		<QueryClientProvider client={queryClient}>
			<EasyModal.Provider />
		</QueryClientProvider>,
	);
	act(() => showApiKeyModal());
	await screen.findByLabelText(/Name/);
};

const radio = (section: string, level: string) =>
	document.getElementById(`api-key-${section}-${level}`) as HTMLInputElement;

const submit = async () => {
	const form = document.querySelector("form") as HTMLFormElement;
	await act(async () => fireEvent.submit(form));
};

const createKey = async () => {
	api.createApiKey.mockResolvedValue({ id: 7, name: "ticket system", key: KEY });
	fireEvent.change(screen.getByLabelText(/Name/), { target: { value: " ticket system " } });
	fireEvent.click(radio("certificates", "manage"));
	await submit();
	await screen.findByText(KEY);
};

describe("ApiKeyModal", () => {
	beforeEach(() => vi.clearAllMocks());
	afterEach(() => cleanup());

	it("cannot be closed while the key is being created", async () => {
		await open(plainUser);
		let finish: (value: unknown) => void = () => {};
		api.createApiKey.mockReturnValue(
			new Promise((resolve) => {
				finish = resolve;
			}),
		);
		fireEvent.change(screen.getByLabelText(/Name/), { target: { value: "ticket system" } });
		fireEvent.click(radio("certificates", "manage"));
		await submit();
		expect(document.querySelector(".btn-close")).toBeNull();
		fireEvent.keyDown(document.querySelector(".modal") as HTMLElement, { key: "Escape", code: "Escape" });
		fireEvent.click(document.querySelector(".modal") as HTMLElement);
		await act(async () => finish({ id: 7, name: "ticket system", key: KEY }));
		expect(await screen.findByText(KEY)).toBeTruthy();
	});

	it("names the reason of a wrong expiry date or IP to screen readers and sends nothing", async () => {
		await open(plainUser);
		fireEvent.change(screen.getByLabelText(/Name/), { target: { value: "x" } });
		fireEvent.click(radio("certificates", "manage"));
		const expires = document.getElementById("api-key-expires") as HTMLInputElement;
		const ips = document.getElementById("api-key-ips") as HTMLInputElement;
		fireEvent.change(expires, { target: { value: "2038-01-18" } });
		fireEvent.change(ips, { target: { value: "10.0.0.999" } });
		await submit();
		for (const [input, text] of [
			[expires, /2038/],
			[ips, /10\.0\.0\.999/],
		] as const) {
			const ids = input.getAttribute("aria-describedby")?.split(" ") ?? [];
			expect(ids).toHaveLength(2);
			expect(document.getElementById(ids[1])?.textContent).toMatch(text);
		}
		expect(api.createApiKey).not.toHaveBeenCalled();
	});

	it("starts with no rights at all and the narrow visibility", async () => {
		await open(plainUser);
		for (const section of ["proxyHosts", "redirectionHosts", "deadHosts", "streams", "accessLists", "certificates"]) {
			expect(radio(section, "hidden").checked).toBe(true);
		}
		expect(radio("visibility", "user").checked).toBe(true);
	});

	it("locks every level above the user's own rights", async () => {
		await open(plainUser);
		// own right: view
		expect(radio("proxyHosts", "view").disabled).toBe(false);
		expect(radio("proxyHosts", "manage").disabled).toBe(true);
		// own right: none
		expect(radio("streams", "hidden").disabled).toBe(false);
		expect(radio("streams", "view").disabled).toBe(true);
		expect(radio("streams", "manage").disabled).toBe(true);
		// own right: manage
		expect(radio("certificates", "manage").disabled).toBe(false);
		// sees only own items
		expect(radio("visibility", "all").disabled).toBe(true);
	});

	it("lets an admin choose every level", async () => {
		await open(admin);
		for (const section of ["proxyHosts", "redirectionHosts", "deadHosts", "streams", "accessLists", "certificates"]) {
			expect(radio(section, "manage").disabled).toBe(false);
		}
		expect(radio("visibility", "all").disabled).toBe(false);
	});

	it("does not grant another section along with the chosen one", async () => {
		await open(admin);
		fireEvent.click(radio("proxyHosts", "manage"));
		expect(radio("certificates", "hidden").checked).toBe(true);
		expect(radio("accessLists", "hidden").checked).toBe(true);
	});

	it("asks for a name and at least one section before it calls the API", async () => {
		await open(plainUser);
		await submit();
		expect(screen.getByText("Please enter a name.")).toBeTruthy();
		expect(screen.getByText("Please grant at least one section.")).toBeTruthy();
		expect(api.createApiKey).not.toHaveBeenCalled();
	});

	it("refuses a wrong IP entry instead of creating a key without the binding", async () => {
		await open(plainUser);
		fireEvent.change(screen.getByLabelText(/Name/), { target: { value: "x" } });
		fireEvent.click(radio("certificates", "view"));
		fireEvent.change(screen.getByLabelText(/IP binding/), { target: { value: "10.10.10.111, 10.10.10" } });
		await submit();
		expect(screen.getByText("Not a valid IP address or network: 10.10.10")).toBeTruthy();
		expect(api.createApiKey).not.toHaveBeenCalled();
	});

	it("sends name, rights, expiry at the end of the local day and the IP list", async () => {
		await open(plainUser);
		api.createApiKey.mockResolvedValue({ id: 7, name: "ticket system", key: KEY });
		fireEvent.change(screen.getByLabelText(/Name/), { target: { value: " ticket system " } });
		fireEvent.click(radio("proxyHosts", "view"));
		fireEvent.click(radio("certificates", "manage"));
		fireEvent.change(screen.getByLabelText(/Expiry date/), { target: { value: "2037-12-31" } });
		fireEvent.change(screen.getByLabelText(/IP binding/), { target: { value: "10.10.10.111, 10.0.0.0/24" } });
		await submit();
		await screen.findByText(KEY);
		expect(api.createApiKey).toHaveBeenCalledWith({
			name: "ticket system",
			permissions: {
				visibility: "user",
				proxyHosts: "view",
				redirectionHosts: "hidden",
				deadHosts: "hidden",
				streams: "hidden",
				accessLists: "hidden",
				certificates: "manage",
			},
			expiresOn: Math.floor(new Date(2037, 11, 31, 23, 59, 59).getTime() / 1000),
			allowedIps: ["10.10.10.111", "10.0.0.0/24"],
		});
	});

	it("shows the backend's reason when the key is refused and stays on the form", async () => {
		await open(plainUser);
		api.createApiKey.mockRejectedValue(new Error("The key cannot have more rights than you do (certificates)"));
		fireEvent.change(screen.getByLabelText(/Name/), { target: { value: "x" } });
		fireEvent.click(radio("certificates", "manage"));
		await submit();
		await screen.findByText("The key cannot have more rights than you do (certificates)");
		expect(screen.getByLabelText(/Name/)).toBeTruthy();
	});

	it("shows the key once with the warning and copies it", async () => {
		clipboard.copyText.mockResolvedValue(true);
		await open(plainUser);
		await createKey();
		expect(screen.getByText("This key is shown only now.")).toBeTruthy();
		await act(async () => fireEvent.click(screen.getByRole("button", { name: "Copy key" })));
		expect(clipboard.copyText).toHaveBeenCalledWith(KEY);
		expect(screen.getByText("The key is in the clipboard.")).toBeTruthy();
	});

	it("says so when copying fails", async () => {
		clipboard.copyText.mockResolvedValue(false);
		await open(plainUser);
		await createKey();
		await act(async () => fireEvent.click(screen.getByRole("button", { name: "Copy key" })));
		expect(screen.getByText(/Copying did not work/)).toBeTruthy();
	});

	it("keeps the key view open on Esc and has no close button in the header", async () => {
		await open(plainUser);
		await createKey();
		const dialog = screen.getByRole("dialog");
		fireEvent.keyDown(dialog, { key: "Escape", code: "Escape", keyCode: 27 });
		fireEvent.mouseDown(dialog);
		fireEvent.click(dialog);
		expect(screen.getByText(KEY)).toBeTruthy();
		expect(screen.queryByLabelText("Close")).toBeNull();
	});

	it("leaves no trace of the key after closing: not in the page, the storage or the query cache", async () => {
		await open(plainUser);
		await createKey();
		await act(async () => fireEvent.click(screen.getByRole("button", { name: "Key is stored, close" })));
		await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
		expect(document.body.innerHTML).not.toContain(KEY);
		expect(JSON.stringify({ ...localStorage })).not.toContain(KEY);
		expect(JSON.stringify({ ...sessionStorage })).not.toContain(KEY);
		const cached = JSON.stringify([
			queryClient
				.getQueryCache()
				.getAll()
				.map((query) => query.state.data),
			queryClient
				.getMutationCache()
				.getAll()
				.map((mutation) => mutation.state.data),
		]);
		expect(cached).not.toContain(KEY);
		expect(window.location.href).not.toContain(KEY);
	});
});
