import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const mutate = vi.fn();
let stored: any;
vi.mock("src/hooks", () => ({
	useSetting: () => ({ data: stored, isLoading: false, error: null }),
	useSetSetting: () => ({ mutate }),
}));

const { default: DefaultSite } = await import("./DefaultSite");

const choose = (value: string) => fireEvent.click(document.querySelector(`input[value="${value}"]`) as Element);
const typeTarget = (value: string) =>
	fireEvent.change(document.querySelector("#redirect") as Element, { target: { value } });
const save = async () => {
	fireEvent.click(screen.getByRole("button"));
	await waitFor(() => expect(mutate).toHaveBeenCalledTimes(1));
	return mutate.mock.calls[0][0];
};

describe("Default site", () => {
	afterEach(() => {
		cleanup();
		mutate.mockReset();
	});

	it("leaves out the redirect target when none was ever set", async () => {
		stored = { value: "congratulations", meta: {} };
		render(<DefaultSite />);
		choose("404");
		expect(await save()).toEqual({ id: "default-site", value: "404", meta: { html: "" } });
	});

	it("does not send a half typed target after switching to another option", async () => {
		stored = { value: "congratulations", meta: {} };
		render(<DefaultSite />);
		choose("redirect");
		typeTarget("exam");
		choose("444");
		expect((await save()).meta).not.toHaveProperty("redirect");
	});

	it("keeps the saved target when another option is chosen", async () => {
		stored = { value: "redirect", meta: { redirect: "https://example.com" } };
		render(<DefaultSite />);
		choose("404");
		expect((await save()).meta.redirect).toBe("https://example.com");
	});

	it("sends the entered target for a redirect", async () => {
		stored = { value: "congratulations", meta: {} };
		render(<DefaultSite />);
		choose("redirect");
		typeTarget("https://example.org");
		expect(await save()).toMatchObject({ value: "redirect", meta: { redirect: "https://example.org" } });
	});
});
