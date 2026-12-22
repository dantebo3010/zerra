export const API_URL = process.env.NEXT_PUBLIC_ZERRA_URL ?? "http://localhost:8000";

/** True on the public website, which runs the demo API instead of a full agent. */
export const HOSTED = API_URL.endsWith("/api/agent");
