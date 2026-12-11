import React, { useEffect, useState } from "react";
import { READ_ONLY_EVENT } from "@/lib/api";

// Shown once any request is refused because the site is read-only (base44/shared/readOnly.ts).
export default function ReadOnlyBanner() {
  const [message, setMessage] = useState("");
  useEffect(() => {
    const show = (e) => setMessage(e.detail || "");
    window.addEventListener(READ_ONLY_EVENT, show);
    return () => window.removeEventListener(READ_ONLY_EVENT, show);
  }, []);
  if (!message) return null;
  return (
    <div role="status" className="fixed inset-x-0 top-0 z-50 border-b bg-amber-50 px-4 py-2 text-center text-sm text-amber-950 dark:bg-amber-950 dark:text-amber-50">
      {message}
    </div>
  );
}
