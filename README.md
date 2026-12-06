# vexlo-app

Minimal pure-Node.js WebSocket TCP relay service. Zero dependencies, runs on
Node.js 18/20/22.

- Listens on `process.env.PORT` (or 3000).
- WebSocket path from `WS_PATH` (default `/vless`).
- Client identity from `VLESS_UUID` (never baked into this repo — set it as an
  environment variable in the hosting console).
- Start command: `node server.js`
