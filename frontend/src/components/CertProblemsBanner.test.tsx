import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";

let data: any;
vi.mock("react-router-dom", () => ({ useNavigate: () => vi.fn() }));
vi.mock("src/hooks", () => ({
	useUser: () => ({ data: { roles: ["admin"] } }),
	useCertProblems: () => ({ data }),
}));
const { CertProblemsBanner } = await import("./CertProblemsBanner");

const cert = { id: 1, name: "a.example", kind: "not_loaded", error: "[emerg] duplicate", daysLeft: 90 };

afterEach(cleanup);

it("stays hidden without problems", () => {
	data = { certificates: [], nginx: null };
	render(<CertProblemsBanner />);
	expect(screen.queryByRole("alert")).toBeNull();
});

it("tells a renewed but not loaded certificate apart from a failed renewal", () => {
	data = { certificates: [cert], nginx: null };
	render(<CertProblemsBanner />);
	expect(screen.getByRole("alert").textContent).toMatch(/renewed, but not loaded: a\.example.*\[emerg\] duplicate/);
});

it("puts an invalid nginx configuration first and counts the certificates", () => {
	data = { certificates: [cert], nginx: { error: "[emerg] boom", since: 5 } };
	render(<CertProblemsBanner />);
	expect(screen.getByRole("alert").textContent).toMatch(/nginx configuration is invalid.*\[emerg\] boom.*and 1 more/);
});

it("offers no certificate link for a pure nginx problem", () => {
	data = { certificates: [], nginx: { error: "[emerg] boom", since: 6 } };
	render(<CertProblemsBanner />);
	expect(screen.queryByText(/View certificates/)).toBeNull();
});
