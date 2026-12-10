import React from "react";
import { Button } from "@/components/ui/button";

/**
 * Catches a page whose code couldn't be downloaded (src/lib/lazyPage.js), most often because the
 * connection dropped, and offers a way back instead of a blank screen.
 */
export default class RouteErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { failed: false };
  }

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error) {
    console.error("A page failed to load", error);
  }

  render() {
    if (!this.state.failed) return this.props.children;
    const offline = typeof navigator !== "undefined" && navigator.onLine === false;
    return (
      <main className="mx-auto flex min-h-[60vh] max-w-md flex-col items-center justify-center gap-4 px-6 text-center">
        <h1 className="text-xl font-semibold">This page couldn't load</h1>
        <p className="text-sm text-muted-foreground" role="alert">
          {offline ? "You're offline. Connect to the internet, then try again." : "Part of Commonveil didn't download. Check your connection, then try again."}
        </p>
        <Button onClick={() => window.location.reload()}>Try again</Button>
      </main>
    );
  }
}
