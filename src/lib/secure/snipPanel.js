// Local presentation state only. Never use it to filter or schedule forum actions.
export function readSnipPanel(raw) {
  try {
    const value = JSON.parse(raw);
    if (typeof value?.closed === "boolean" &&
        (value.seen === null || (Array.isArray(value.seen) && value.seen.every((id) => typeof id === "string")))) {
      return { closed: value.closed, seen: value.seen };
    }
  } catch { /* Invalid or unavailable storage starts with the panel open. */ }
  return { closed: false, seen: null };
}

export function closeSnipPanel(panel) {
  return panel.closed ? panel : { ...panel, closed: true };
}

export function observeSnipPanel(panel, report) {
  if (!report?.enabled || !report.manager || report.stale || !Array.isArray(report.snips)) return panel;
  const ids = [...new Set(report.snips.map((snip) => snip?.id).filter((id) => typeof id === "string" && id))];
  // The first fresh snapshot establishes a baseline, including if closed before it arrived.
  if (panel.seen === null) return { ...panel, seen: ids };
  const known = new Set(panel.seen);
  const added = ids.filter((id) => !known.has(id));
  if (!added.length) return panel;
  // Keep previously observed IDs even if a proposal disappears from a later snapshot.
  return { closed: false, seen: [...panel.seen, ...added] };
}
