// The full-data export for moving the site to a new host (docs/HOSTING_MOVE.md, step 1). The
// owner's browser pages through every entity with these actions and builds the folder that
// `commonveil-server import-base44` reads (src/lib/hostingExport.js).
//
// Only the host owner, and only while the site is read-only (readOnly.ts): an export taken while
// people can still write wouldn't match the copy, and it shouldn't be something anyone can do on
// an ordinary day. Short-lived records are left out: people sign in again on the new host.
import { ApiError, type Actions } from "../http.ts";
import { RULES } from "../rules.generated.ts";
import { readOnlyState } from "../readOnly.ts";

export const NOT_EXPORTED = Object.freeze(["CvChallenge", "CvRefresh", "FedNonce", "MaintenanceRun", "PushCode", "SnipCache", "VoiceTicket"]);
export const EXPORT_PAGE = 200;
const LINK_SECONDS = 600;

export const exportEntities = () => Object.keys(RULES).filter((n) => !NOT_EXPORTED.includes(n)).sort();

async function allowed(sr: any, user: any) {
  if (!user || user.role !== "admin" || user.site_owner !== true) throw new ApiError(403, "OWNER_ONLY", "Only the host owner can export the site.");
  if (!(await readOnlyState(sr)).on) throw new ApiError(409, "NOT_READ_ONLY", "Make the site read-only first, so the export matches what the new host gets.");
}

export const exportActions: Actions = {
  async site_export_list({ sr, user }) {
    await allowed(sr, user);
    return { entities: exportEntities(), left_out: [...NOT_EXPORTED], page: EXPORT_PAGE };
  },
  async site_export_page({ sr, user, body }) {
    await allowed(sr, user);
    const entity = body.entity;
    if (typeof entity !== "string" || !exportEntities().includes(entity)) throw new ApiError(400, "BAD_ENTITY", "Unknown entity.");
    const skip = body.skip;
    if (!Number.isInteger(skip) || skip < 0) throw new ApiError(400, "BAD_REQUEST", "Invalid page.");
    const records = await sr.entities[entity].filter({}, "created_date", EXPORT_PAGE, skip);
    // Attachment rows point at stored (already end-to-end encrypted) files: short-lived links to fetch them.
    const files: Record<string, string> = {};
    if (entity === "Attachment") {
      for (const r of records) {
        if (typeof r.file_uri === "string" && r.file_uri && !files[r.file_uri]) {
          const { signed_url } = await sr.integrations.Core.CreateFileSignedUrl({ file_uri: r.file_uri, expires_in: LINK_SECONDS });
          files[r.file_uri] = signed_url;
        }
      }
    }
    return { records, files, next: records.length === EXPORT_PAGE ? skip + EXPORT_PAGE : null };
  },
};
