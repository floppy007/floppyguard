import { useQuery } from "@tanstack/react-query";
import { type ApiKey, getApiKeys } from "src/api/backend";

export const API_KEYS_QUERY_KEY = ["api-keys"];

const useApiKeys = (options = {}) => {
	return useQuery<ApiKey[], Error>({
		queryKey: API_KEYS_QUERY_KEY,
		queryFn: getApiKeys,
		staleTime: 60 * 1000,
		...options,
	});
};

export { useApiKeys };
