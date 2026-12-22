"use client";

import { useCallback, useEffect, useState } from "react";
import { API_URL, HOSTED } from "./hosted";

export class ApiError extends Error {}

export async function api<T>(path: string, method: "GET" | "POST" | "DELETE" = "GET", body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(API_URL + path, {
      method,
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(
      HOSTED
        ? "The demo server could not be reached. Check your connection and try again."
        : `The Zerra agent is not reachable at ${API_URL}. Start it with "docker compose up", then try again.`,
    );
  }
  if (!response.ok) {
    const detail: unknown = await response.json().then((json) => json.detail, () => null);
    throw new ApiError(typeof detail === "string" ? detail : `The request failed with status ${response.status}.`);
  }
  return response.json();
}

export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : "Something went wrong. Try again.";
}

/** Load a path, and load it again after `reload()` or every `poll` milliseconds. */
export function useApi<T>(path: string | null, poll?: number) {
  const [result, setResult] = useState<{ path: string; data?: T; error?: string }>();
  const [version, setVersion] = useState(0);
  const reload = useCallback(() => setVersion((value) => value + 1), []);

  useEffect(() => {
    if (!path) return;
    let current = true;
    api<T>(path).then(
      (data) => current && setResult({ path, data }),
      (error) => current && setResult({ path, error: messageOf(error) }),
    );
    return () => {
      current = false;
    };
  }, [path, version]);

  useEffect(() => {
    if (!poll) return;
    const timer = setInterval(reload, poll);
    return () => clearInterval(timer);
  }, [poll, reload]);

  const fresh = result?.path === path ? result : undefined;
  return { data: fresh?.data, error: fresh?.error, loading: path !== null && !fresh, reload };
}

/** Run one request at a time and keep its error for display. */
export function useAction() {
  const [busy, setBusy] = useState<string>();
  const [error, setError] = useState<string>();

  const run = useCallback(async <T,>(name: string, work: () => Promise<T>): Promise<T | undefined> => {
    setBusy(name);
    setError(undefined);
    try {
      return await work();
    } catch (failure) {
      setError(messageOf(failure));
    } finally {
      setBusy(undefined);
    }
  }, []);

  return { busy, error, run };
}
