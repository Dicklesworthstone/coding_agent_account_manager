"use client";

import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import {
  ApiError,
  API_RESOURCES,
  type ApiResource,
  type Connection,
  connectionFromFragment,
  streamEvents,
  validateConnection,
} from "./api";

// The connection to `caam serve` lives in a small external store, shared by
// every route. Credentials stay in this tab's memory, never in browser storage.
interface ConnectionSnapshot {
  generation: number;
  conn: Connection | null;
  updates: "idle" | "connecting" | "live" | "reconnecting";
  /** The optional CLI handoff has been read (false during the first render). */
  loaded: boolean;
  /** The API rejected the token; the user has to reconnect. */
  rejected: boolean;
  error?: string;
}

let snapshot: ConnectionSnapshot = { generation: 0, conn: null, loaded: false, rejected: false, updates: "idle" };
const listeners = new Set<() => void>();

function setSnapshot(next: Omit<ConnectionSnapshot, "generation" | "updates">) {
  stopEvents();
  snapshot = { ...next, generation: snapshot.generation + 1, updates: next.conn ? "connecting" : "idle" };
  for (const listener of listeners) {
    listener();
  }
  syncEvents();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  syncEvents();
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) {
      stopEvents();
      setUpdates("idle");
    }
  };
}

const serverSnapshot: ConnectionSnapshot = { generation: 0, conn: null, loaded: false, rejected: false, updates: "idle" };

// One stream belongs to the active in-memory connection, not to any page or
// resource hook. The last subscriber leaving releases its reader and timers.
interface EventSession {
  conn: Connection;
  failures: number;
  controller?: AbortController;
  reconnect?: ReturnType<typeof setTimeout>;
  watchdog?: ReturnType<typeof setTimeout>;
}
let eventSession: EventSession | undefined;
const resourceVersions: Record<ApiResource, number> = {
  status: 0, profiles: 0, usage: 0, activity: 0, coordinators: 0,
};
const resourceListeners = new Map<ApiResource, Set<() => void>>();
const pendingResources = new Set<ApiResource>();
let invalidationTimer: ReturnType<typeof setTimeout> | undefined;

function setUpdates(updates: ConnectionSnapshot["updates"]) {
  if (snapshot.updates === updates) return;
  // Stream health must not change the session generation or reset user forms.
  snapshot = { ...snapshot, updates };
  for (const listener of listeners) listener();
}

function invalidateResources(resources: readonly ApiResource[]) {
  for (const resource of resources) {
    // Invalidate outstanding reads immediately, even before the coalesced
    // refresh runs. A delayed REST reply must not overwrite newer state.
    resourceVersions[resource] += 1;
    pendingResources.add(resource);
  }
  if (pendingResources.size === 0 || invalidationTimer !== undefined) return;
  invalidationTimer = setTimeout(() => {
    invalidationTimer = undefined;
    const resources = [...pendingResources];
    pendingResources.clear();
    for (const resource of resources) {
      for (const listener of resourceListeners.get(resource) ?? []) listener();
    }
  }, 100);
}

function subscribeResource(resource: ApiResource, listener: () => void) {
  let subscribers = resourceListeners.get(resource);
  if (!subscribers) {
    subscribers = new Set();
    resourceListeners.set(resource, subscribers);
  }
  subscribers.add(listener);
  return () => {
    subscribers.delete(listener);
    if (subscribers.size === 0) resourceListeners.delete(resource);
  };
}

// Explicit provider measurements use this revision to reject stale replies
// after a local source event, without turning SSE into automatic quota probes.
export function resourceVersion(resource: ApiResource): number {
  return resourceVersions[resource];
}

export function useResourceVersion(resource: ApiResource): number {
  const subscribe = useCallback((listener: () => void) => subscribeResource(resource, listener), [resource]);
  return useSyncExternalStore(subscribe, () => resourceVersions[resource], () => 0);
}

function stopEvents() {
  const session = eventSession;
  eventSession = undefined;
  if (session) {
    clearTimeout(session.reconnect);
    clearTimeout(session.watchdog);
    session.controller?.abort();
  }
  clearTimeout(invalidationTimer);
  invalidationTimer = undefined;
  pendingResources.clear();
}

function activeSession(session: EventSession): boolean {
  return eventSession === session && isCurrentConnection(session.conn) && listeners.size > 0;
}

async function runEventAttempt(session: EventSession) {
  if (!activeSession(session)) return;
  const controller = new AbortController();
  session.controller = controller;
  let openedAt: number | undefined;
  const armWatchdog = (delay: number) => {
    clearTimeout(session.watchdog);
    session.watchdog = setTimeout(() => controller.abort(), delay);
  };
  // Bound an unresponsive handshake as well as a silent established stream.
  armWatchdog(10_000);
  try {
    await streamEvents(session.conn, controller.signal, {
      onOpen: () => {
        if (!activeSession(session) || controller.signal.aborted) return;
        openedAt = Date.now();
        setUpdates("live");
        invalidateResources(API_RESOURCES);
        armWatchdog(45_000);
      },
      onActivity: () => {
        if (activeSession(session) && !controller.signal.aborted) armWatchdog(45_000);
      },
      onInvalidate: (resources) => {
        if (activeSession(session) && !controller.signal.aborted) invalidateResources(resources);
      },
    });
  } catch (error) {
    if (activeSession(session) && !controller.signal.aborted && error instanceof ApiError && error.unauthorized) {
      rejectConnection(session.conn);
      return;
    }
    // EOF, malformed frames, timeout, and network failure all recover through a
    // fresh stream and authoritative refetch. Do not expose server payloads.
  } finally {
    clearTimeout(session.watchdog);
  }
  if (!activeSession(session)) return;
  // A server repeatedly opening and closing must still back off. Reset the
  // delay only after an established connection survived multiple heartbeats.
  if (openedAt !== undefined && Date.now() - openedAt >= 30_000) session.failures = 0;
  const delay = Math.min(30_000, 1_000 * 2 ** session.failures);
  session.failures = Math.min(session.failures + 1, 5);
  setUpdates("reconnecting");
  session.reconnect = setTimeout(() => { void runEventAttempt(session); }, delay);
}

function syncEvents() {
  if (!snapshot.conn || listeners.size === 0 || eventSession?.conn === snapshot.conn) return;
  const session: EventSession = { conn: snapshot.conn, failures: 0 };
  eventSession = session;
  setUpdates("connecting");
  void runEventAttempt(session);
}


function forgetLegacyConnection() {
  try {
    window.localStorage.removeItem("caam.connection");
  } catch {
    // Storage may be unavailable; it is never needed for a connection.
  }
}

/**
 * Loads the connection once in the browser: a token handed over in the URL
 * fragment is scrubbed before validation or any authenticated request starts.
 */
export function initConnection() {
  if (typeof window === "undefined") {
    return;
  }
  const hash = window.location.hash;
  const hasToken = new URLSearchParams(hash.replace(/^#/, "")).has("token");
  if (snapshot.loaded && !hasToken) return;
  if (hasToken) {
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
  }
  forgetLegacyConnection();
  try {
    setSnapshot({ conn: connectionFromFragment(hash), loaded: true, rejected: false });
  } catch (error) {
    setSnapshot({ conn: null, loaded: true, rejected: false, error: error instanceof Error ? error.message : "Invalid connection link." });
  }
}

export function connect(conn: Connection) {
  setSnapshot({ conn: validateConnection(conn), loaded: true, rejected: false });
}

export function disconnect() {
  setSnapshot({ conn: null, loaded: true, rejected: false });
}

export function isCurrentConnection(conn: Connection): boolean {
  return snapshot.conn === conn;
}

export function rejectConnection(conn: Connection) {
  if (isCurrentConnection(conn)) {
    setSnapshot({ conn: null, loaded: true, rejected: true });
  }
}

/** Resets the store (tests). */
export function resetConnectionForTests() {
  setSnapshot({ conn: null, loaded: false, rejected: false });
}

export function useConnection(): ConnectionSnapshot {
  const state = useSyncExternalStore(subscribe, () => snapshot, () => serverSnapshot);
  useEffect(() => {
    initConnection();
    const onHashChange = () => initConnection();
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);
  return state;
}

export interface ApiState<T> {
  data?: T;
  error?: ApiError;
  loading: boolean;
  checkedAt?: string;
  reload: () => void;
}

/**
 * Refetches authoritative data after coalesced resource invalidations. Healthy
 * streams retain a 60-second refresh for time-based expiry and coordinator state;
 * an unavailable stream falls back to intervalMs. A rejected token disconnects.
 * fetcher must be stable (a module-level function or a memoized period query).
 */
export function useApi<T>(
  resource: ApiResource,
  fetcher: (conn: Connection, signal: AbortSignal) => Promise<T>,
  intervalMs = 15_000,
): ApiState<T> {
  const { conn } = useConnection();
  const [result, setResult] = useState<{
    data?: T; error?: ApiError; for?: Connection; fetcher?: typeof fetcher; tick?: number; checkedAt?: string;
  }>({});
  const [tick, setTick] = useState(0);
  const [polling, setPolling] = useState(false);
  const generation = useRef(0);

  useEffect(() => {
    if (!conn) {
      return;
    }
    let controller: AbortController | undefined;
    let timeout: ReturnType<typeof setTimeout> | undefined;
    let lastRequestAt = 0;
    const run = () => {
      if (!isCurrentConnection(conn)) return;
      lastRequestAt = Date.now();
      const requestGeneration = ++generation.current;
      const resourceVersion = resourceVersions[resource];
      const currentRequest = () => requestGeneration === generation.current &&
        isCurrentConnection(conn) && resourceVersion === resourceVersions[resource];
      controller?.abort();
      clearTimeout(timeout);
      controller = new AbortController();
      const requestController = controller;
      let timedOut = false;
      timeout = setTimeout(() => { timedOut = true; requestController.abort(); }, 10_000);
      fetcher(conn, requestController.signal).then(
        (data) => {
          if (currentRequest() && !requestController.signal.aborted) {
            setResult({ data, for: conn, fetcher, tick, checkedAt: new Date().toISOString() });
          }
        },
        (err: unknown) => {
          if (!currentRequest() || (requestController.signal.aborted && !timedOut)) {
            return;
          }
          const error = timedOut
            ? new ApiError(0, "The local API did not respond within 10 seconds. Check caam serve and refresh.")
            : err instanceof ApiError ? err : new ApiError(0, "The API returned an unexpected response.");
          if (error.unauthorized) {
            rejectConnection(conn);
            return;
          }
          setResult((prev) => ({
            data: prev.for === conn && prev.fetcher === fetcher ? prev.data : undefined,
            error, for: conn, fetcher, tick, checkedAt: new Date().toISOString(),
          }));
        },
      ).finally(() => {
        if (requestGeneration === generation.current) {
          clearTimeout(timeout);
          setPolling(false);
        }
      });
    };
    const unsubscribe = subscribeResource(resource, () => { setPolling(true); run(); });
    run();
    const id = setInterval(() => {
      const healthy = snapshot.updates === "live";
      if (!healthy || Date.now() - lastRequestAt >= Math.max(60_000, intervalMs)) {
        setPolling(true);
        run();
      }
    }, intervalMs);
    return () => {
      unsubscribe();
      generation.current += 1;
      controller?.abort();
      clearTimeout(timeout);
      clearInterval(id);
    };
  }, [conn, fetcher, intervalMs, resource, tick]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  const current = result.for === conn && result.fetcher === fetcher;
  return {
    data: current ? result.data : undefined,
    error: current ? result.error : undefined,
    loading: !!conn && (!current || result.tick !== tick || polling),
    checkedAt: current ? result.checkedAt : undefined,
    reload,
  };
}
