// Everything behind /app and /admin, loaded as one file the first time someone opens the app
// (src/App.jsx), so moving between its screens never waits on another download.
export { default as AppRoot } from "./AppRoot";
export { default as AppHome } from "./Home";
export { default as ServerView } from "./ServerView";
export { default as EventAnswer } from "./EventAnswer";
export { default as ServerSettings } from "./ServerSettings";
export { default as Discover } from "./Discover";
export { default as JoinInvite } from "./JoinInvite";
export { default as UserSettings } from "./UserSettings";
export { default as Admin } from "./Admin";
