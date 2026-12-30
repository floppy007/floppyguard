import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook } from "@testing-library/react";
import type { ReactNode } from "react";
import { expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({ updateUser: vi.fn() }));
vi.mock("src/api/backend", async (importOriginal) => ({
	...(await importOriginal<typeof import("src/api/backend")>()),
	...api,
}));

const { useSetUser } = await import("./useUser");
const { API_KEYS_QUERY_KEY } = await import("./useApiKeys");

it("saving a user refreshes the API key list, which shows the rights of the owners", async () => {
	const client = new QueryClient();
	client.setQueryData(API_KEYS_QUERY_KEY, []);
	api.updateUser.mockResolvedValue({ id: 2 });
	const { result } = renderHook(() => useSetUser(), {
		wrapper: ({ children }: { children: ReactNode }) => (
			<QueryClientProvider client={client}>{children}</QueryClientProvider>
		),
	});
	await act(async () => {
		await result.current.mutateAsync({ id: 2 } as Parameters<typeof result.current.mutateAsync>[0]);
	});
	expect(client.getQueryState(API_KEYS_QUERY_KEY)?.isInvalidated).toBe(true);
});
