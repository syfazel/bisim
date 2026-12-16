// Bisim v4.1 — connection settings (see README-fa.md). No secrets ever go here: both values below are public identifiers.
export const CONFIG = {
  // (b) our own token + public-list server (Node). Example: "https://bisim-token.example.com". Takes priority when set.
  // When the web app is served BY that server, "" also works (same origin is used automatically).
  tokenServer: "",
  // (a) LiveKit Cloud "Development token server" ID of project "bisim" (dev/test only — LiveKit says not for production).
  devTokenServerId: "bisim-2kcmwl",
  // LiveKit project URL (informational; the token server returns it with every token).
  livekitUrl: "wss://bisim-hl12b8c1.livekit.cloud",
};
