import React, { useEffect, useState } from "react";
import { Lock } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { ErrorNote } from "@/components/site/bits";
import { callFn } from "@/lib/api";
import { buildExport } from "@/lib/hostingExport";

// The site-wide read-only switch (base44/shared/readOnly.ts), for the final copy when the site
// moves host. Only the host owner can change it; other site admins see whether it's on.
export default function ReadOnlySwitch({ owner }) {
  const [state, setState] = useState(null);
  const [message, setMessage] = useState("");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");
  const [exporting, setExporting] = useState("");
  const [exported, setExported] = useState(null);

  useEffect(() => {
    callFn("admin", { action: "site_read_only_get" })
      .then((s) => { setState(s); setMessage(s.read_only ? s.message : ""); })
      .catch((e) => setError(e.message));
  }, []);

  const set = async (on) => {
    setWorking(true);
    setError("");
    try {
      const s = await callFn("admin", { action: "site_read_only_set", on, ...(on && message.trim() ? { message: message.trim() } : {}) });
      setState((old) => ({ ...old, read_only: s.read_only, message: s.message }));
    } catch (e) {
      setError(e.message);
    } finally {
      setWorking(false);
    }
  };

  // The full-data export (src/lib/hostingExport.js): only while read-only, so it matches the copy.
  const download = async () => {
    setError("");
    setExported(null);
    setExporting("Starting…");
    try {
      const fetchFile = async (url) => {
        const res = await fetch(url);
        if (!res.ok) throw new Error(`A file couldn't be downloaded (${res.status}). Try again.`);
        return res.arrayBuffer();
      };
      const { archive, manifest } = await buildExport((action, body) => callFn("admin", { action, ...body }), fetchFile, setExporting);
      const link = document.createElement("a");
      link.href = URL.createObjectURL(archive);
      link.download = `commonveil-export-${new Date().toISOString().slice(0, 10)}.tar`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
      setExported(Object.values(manifest).reduce((n, m) => n + m.count, 0));
    } catch (e) {
      setError(e.message);
    } finally {
      setExporting("");
    }
  };

  if (!state && !error) return null;
  const on = state?.read_only === true;
  return (
    <section className="space-y-3 rounded-lg border p-4" aria-labelledby="read-only-title">
      <div className="flex items-center gap-2"><Lock size={18} aria-hidden="true" /><h3 id="read-only-title" className="font-semibold">Read-only mode</h3></div>
      <p className="text-xs text-muted-foreground">
        For moving this site to a new host. While it's on, people can read but nothing they send or change saves, sign-ins and scheduled tidying pause, and everyone sees a notice. Only this setting can still be changed. Turn it on just before the final copy, and off again if you need to go back.
      </p>
      <p className="text-sm font-medium">{on ? "On: the site is read-only." : "Off."}</p>
      {owner && !on && (
        <div className="space-y-1.5">
          <Label htmlFor="read-only-message">Notice (optional)</Label>
          <Textarea id="read-only-message" maxLength={300} value={message} onChange={(e) => setMessage(e.target.value)}
            placeholder="Commonveil is read-only for a short while for maintenance." />
        </div>
      )}
      {owner && (
        <Button variant={on ? "outline" : "destructive"} disabled={working} onClick={() => set(!on)}>
          {working ? "Saving…" : on ? "Turn read-only off" : "Make the site read-only"}
        </Button>
      )}
      {owner && on && (
        <div className="space-y-2 border-t pt-3">
          <p className="text-xs text-muted-foreground">
            Download everything for the new host: one .tar file to unpack and give to <code>commonveil-server import-base44</code>. It holds every account's records, including password hashes and encrypted keys, so keep it private and delete it once the move is done. Sign-in sessions aren't included: people sign in again on the new host.
          </p>
          <Button variant="outline" disabled={Boolean(exporting)} onClick={download}>{exporting ? "Exporting…" : "Download the export"}</Button>
          {exporting && <p className="text-xs text-muted-foreground" aria-live="polite">{exporting}</p>}
          {exported !== null && <p className="text-sm">Exported {exported} records. Check the import's counts and hashes match <code>manifest.json</code>.</p>}
        </div>
      )}
      {!owner && <p className="text-xs text-muted-foreground">Only the host owner can change this.</p>}
      {error && <ErrorNote>{error}</ErrorNote>}
    </section>
  );
}
