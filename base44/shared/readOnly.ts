// The site-wide read-only switch, for the final copy when the site moves host (docs/HOSTING_MOVE.md).
// While it's on, every write a backend function makes through the entity clients is refused with
// 503 READ_ONLY, whatever the action; reads carry on. The site policy is the one exception, so the
// owner can turn the switch off again. Scheduled maintenance pauses too (maintenance.ts).
//
// It works on the entity clients, not on a list of actions, so a new action can't forget it.
// Known gap: an entity whose rules let people write to it directly from the browser (Resource)
// isn't covered, because those writes never reach a function. The app doesn't write to it that way.
import { ApiError } from "./http.ts";

export const READ_ONLY_DEFAULT_MESSAGE =
  "Commonveil is read-only for a short while for maintenance. You can read, but nothing you send or change will save until it's back.";
export const MAX_READ_ONLY_MESSAGE = 300;

const WRITES = new Set(["create", "update", "delete", "bulkCreate", "bulkUpdate", "updateMany", "deleteMany", "upsert"]);
// Only this entity stays writable, so the switch can be turned off.
const EXEMPT = new Set(["SitePolicy"]);
const CACHE_MS = 15_000;

let cache: { at: number; on: boolean; message: string } | null = null;

/** Whether the switch is on. Read at most every 15 seconds per running copy of a function. */
export async function readOnlyState(sr: any, now = Date.now()): Promise<{ on: boolean; message: string }> {
  if (cache && now - cache.at < CACHE_MS) return cache;
  let row: any = null;
  try {
    row = (await sr.entities.SitePolicy.filter({ scope: "site" }, "created_date", 1))[0] || null;
  } catch {
    // If the policy can't be read, keep the last answer rather than guess "off".
    if (cache) return cache;
  }
  cache = { at: now, on: row?.read_only === true, message: cleanMessage(row?.read_only_message) || READ_ONLY_DEFAULT_MESSAGE };
  return cache;
}

/** Forget the cached state (after the owner changes it, and in tests). */
export function clearReadOnlyCache() {
  cache = null;
}

export function cleanMessage(value: unknown): string {
  return typeof value === "string" ? value.trim().slice(0, MAX_READ_ONLY_MESSAGE) : "";
}

export const readOnlyError = (message: string) => new ApiError(503, "READ_ONLY", message || READ_ONLY_DEFAULT_MESSAGE);

const bound = (target: any, value: any) => (typeof value === "function" ? value.bind(target) : value);

function guardEntity(handle: any, message: string) {
  return new Proxy(handle, {
    get(target, prop) {
      if (typeof prop === "string" && WRITES.has(prop)) {
        return () => Promise.reject(readOnlyError(message));
      }
      return bound(target, Reflect.get(target, prop, target));
    },
  });
}

/** The same client, with writes to every entity but the site policy refused. */
export function guardWrites(client: any, message: string): any {
  if (!client || typeof client !== "object") return client;
  const entities = client.entities;
  const guarded = entities
    ? new Proxy(entities, {
        get(target, prop) {
          const handle = Reflect.get(target, prop, target);
          if (typeof prop !== "string" || EXEMPT.has(prop) || !handle || typeof handle !== "object") return bound(target, handle);
          return guardEntity(handle, message);
        },
      })
    : entities;
  return new Proxy(client, {
    get(target, prop) {
      if (prop === "entities") return guarded;
      if (prop === "asServiceRole") return guardWrites(Reflect.get(target, prop, target), message);
      return bound(target, Reflect.get(target, prop, target));
    },
  });
}
