import React, { Suspense } from "react";
import { lazyPage } from "@/lib/lazyPage";
import RouteErrorBoundary from "@/components/RouteErrorBoundary";
import ReadOnlyBanner from "@/components/ReadOnlyBanner";
import { Toaster } from "@/components/ui/toaster";
import { QueryClientProvider } from "@tanstack/react-query";
import { queryClientInstance } from "@/lib/query-client";
import { BrowserRouter as Router, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { AuthProvider, useAuth } from "@/lib/AuthContext";
import UserNotRegisteredError from "@/components/UserNotRegisteredError";
import ScrollToTop from "@/components/ScrollToTop";
import Seo from "@/components/site/Seo";
import ProtectedRoute from "@/components/ProtectedRoute";
import SiteLayout from "@/components/site/SiteLayout";
import { FullScreenLoading } from "@/components/site/bits";
import Home from "@/pages/site/Home";
import ResourcesIndex from "@/pages/site/Resources";
import Releases from "@/pages/site/Releases";
import Privacy from "@/pages/site/Privacy";
import Security from "@/pages/site/Security";
import SecureNet from "@/pages/site/SecureNet";
import ReportSecurityIssue from "@/pages/site/ReportSecurityIssue";
import Search from "@/pages/site/Search";
import { HelpArticle, HelpGuide, HelpIndex } from "@/pages/site/Help";
import NotFound from "@/pages/site/NotFound";
const Login = lazyPage(() => import("@/pages/Login"));
const Register = lazyPage(() => import("@/pages/Register"));
const ForgotPassword = lazyPage(() => import("@/pages/ForgotPassword"));
const ResetPassword = lazyPage(() => import("@/pages/ResetPassword"));
const InviteLanding = lazyPage(() => import("@/pages/site/InviteLanding"));
import EventInvite from "@/pages/site/EventInvite";
import PublicProfile from "@/pages/site/PublicProfile";
import Terms from "@/pages/site/Terms";
import SiteRules from "@/pages/site/SiteRules";
const appPages = () => import("@/pages/app/appPages");
const AppRoot = lazyPage(() => appPages().then((m) => ({ default: m.AppRoot })));
const AppHome = lazyPage(() => appPages().then((m) => ({ default: m.AppHome })));
const ServerView = lazyPage(() => appPages().then((m) => ({ default: m.ServerView })));
const EventAnswer = lazyPage(() => appPages().then((m) => ({ default: m.EventAnswer })));
const ServerSettings = lazyPage(() => appPages().then((m) => ({ default: m.ServerSettings })));
const Discover = lazyPage(() => appPages().then((m) => ({ default: m.Discover })));
const JoinInvite = lazyPage(() => appPages().then((m) => ({ default: m.JoinInvite })));
const UserSettings = lazyPage(() => appPages().then((m) => ({ default: m.UserSettings })));
const Admin = lazyPage(() => appPages().then((m) => ({ default: m.Admin })));

function RedirectToLogin() {
  const location = useLocation();
  return <Navigate to={`/login?returnTo=${encodeURIComponent(location.pathname + location.search)}`} replace />;
}

function AppRoutes() {
  const { isLoadingAuth, isLoadingPublicSettings, authError, isAuthenticated } = useAuth();
  // Someone signed in will open the app, so fetch it once the page is idle. The service worker
  // then keeps it, so the app still opens offline after a visit that only saw the public site.
  React.useEffect(() => {
    if (!isAuthenticated) return undefined;
    const fetchApp = () => appPages().catch(() => {});
    if (typeof window.requestIdleCallback === "function") {
      const id = window.requestIdleCallback(fetchApp, { timeout: 5000 });
      return () => window.cancelIdleCallback?.(id);
    }
    const id = window.setTimeout(fetchApp, 2000);
    return () => window.clearTimeout(id);
  }, [isAuthenticated]);
  if (isLoadingPublicSettings || isLoadingAuth) return <FullScreenLoading />;
  if (authError?.type === "user_not_registered") return <UserNotRegisteredError />;

  return (
    <RouteErrorBoundary>
    <Suspense fallback={<FullScreenLoading />}>
    <Routes>
      <Route element={<SiteLayout />}>
        <Route index element={<Home />} />
        <Route path="resources" element={<ResourcesIndex />} />
        <Route path="releases" element={<Releases />} />
        {/* Guides, learning paths, the wiki and the blog were removed in 0.15.0. */}
        {["blog", "blog/:slug", "guides", "guides/:slug", "paths", "paths/:slug", "wiki", "wiki/:slug", "saved"].map((p) => (
          <Route key={p} path={p} element={<Navigate to="/help" replace />} />
        ))}
        <Route path="help" element={<HelpIndex />} />
        <Route path="help/guide" element={<HelpGuide />} />
        <Route path="help/:slug" element={<HelpArticle />} />
        <Route path="privacy" element={<Privacy />} />
        <Route path="secure-net" element={<SecureNet />} />
        <Route path="security" element={<Security />} />
        <Route path="security/report" element={<ReportSecurityIssue />} />
        <Route path="search" element={<Search />} />
        <Route path="invite/:code" element={<InviteLanding />} />
        <Route path="e/:eventId" element={<EventInvite />} />
        <Route path="u/:username" element={<PublicProfile />} />
        <Route path="terms" element={<Terms />} />
        <Route path="rules" element={<SiteRules />} />
        <Route path="*" element={<NotFound />} />
      </Route>
      <Route path="login" element={<Login />} />
      <Route path="register" element={<Register />} />
      <Route path="forgot-password" element={<ForgotPassword />} />
      <Route path="reset-password" element={<ResetPassword />} />
      <Route element={<ProtectedRoute unauthenticatedElement={<RedirectToLogin />} />}>
        <Route path="app" element={<AppRoot />}>
          <Route index element={<AppHome />} />
          <Route path="c/:conversationId" element={<AppHome />} />
          <Route path="s/:serverId" element={<ServerView />} />
          <Route path="s/:serverId/settings" element={<ServerSettings />} />
          <Route path="s/:serverId/settings/channel/:channelId" element={<ServerSettings />} />
          <Route path="s/:serverId/settings/:section" element={<ServerSettings />} />
          <Route path="s/:serverId/:channelId" element={<ServerView />} />
          <Route path="s/:serverId/:channelId/:threadId" element={<ServerView />} />
          <Route path="e/:eventId" element={<EventAnswer />} />
          <Route path="discover" element={<Discover />} />
          <Route path="join/:code" element={<JoinInvite />} />
          <Route path="settings" element={<UserSettings />} />
          <Route path="settings/:section" element={<UserSettings />} />
        </Route>
        <Route path="admin" element={<Admin />} />
      </Route>
    </Routes>
    </Suspense>
    </RouteErrorBoundary>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <QueryClientProvider client={queryClientInstance}>
        <Router>
          <ScrollToTop />
          <Seo />
          <AppRoutes />
        </Router>
        <Toaster />
        <ReadOnlyBanner />
      </QueryClientProvider>
    </AuthProvider>
  );
}