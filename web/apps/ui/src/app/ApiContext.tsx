import { createContext, useContext, type ReactNode } from "react";
import { api as defaultApi, type ApiClient } from "@/lib/api";

const ApiContext = createContext<ApiClient>(defaultApi);

/** Inject an API client (tests pass a stub; the app uses the default singleton). */
export function ApiProvider({ client, children }: { client: ApiClient; children: ReactNode }) {
  return <ApiContext.Provider value={client}>{children}</ApiContext.Provider>;
}

export function useApi(): ApiClient {
  return useContext(ApiContext);
}
