// Pages that load only when someone opens them, so the public site doesn't download the app's
// encryption code, servers, voice and settings on a first visit (the Leptos trial, PR #47, found the
// whole app shipped as one 584 KB file).
//
// After a new release, a page that was already open can ask for a file the server no longer has.
// Then it reloads once to fetch the new release, rather than showing a broken screen. If that
// reload doesn't help, the error goes through as before.
import { lazy } from "react";

const KEY = "cv-reloaded-for-chunk";

function storage() {
  try {
    return window.sessionStorage;
  } catch {
    return null;
  }
}

export function lazyPage(load) {
  return lazy(async () => {
    try {
      const mod = await load();
      try { storage()?.removeItem(KEY); } catch { /* storage may be unavailable */ }
      return mod;
    } catch (error) {
      const s = storage();
      let already = false;
      try { already = s?.getItem(KEY) === "1"; } catch { /* storage may be unavailable */ }
      if (s && !already && typeof window !== "undefined" && navigator.onLine !== false) {
        // Reload only once the marker is saved: without it, a file that stays missing would
        // reload the page over and over.
        let marked = false;
        try {
          s.setItem(KEY, "1");
          marked = true;
        } catch { /* storage full or refused: show the error instead */ }
        if (marked) {
          window.location.reload();
          return new Promise(() => {}); // the page is going away
        }
      }
      throw error;
    }
  });
}
