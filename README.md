# Personal relay server

A small personal server for staying in touch with friends: it connects devices, relays live messages and calls, and stores nothing by default. Everything it passes is end-to-end encrypted; without a key it answers 404.

## Deploy (free)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/loveCapi26/edge-worker)

1. Press the button, sign in to Cloudflare and press **Deploy**.
2. Open the address of the new worker: it shows one page with a button back to the app, and the app claims the server for you (only once, within a day after deploying).

Runs on the Cloudflare free plan (Workers + one Durable Object). Request logs are off.

## Updates

The server updates itself from the owner's app: the app carries the server's code signed with the release key, hands it over the owner's channel, and the server checks the signature and installs it (on Cloudflare through the API with a token the owner gives once; it stays only on the server). The address and the data stay. No GitHub step is needed.

## Optional: TURN for calls

```
npx wrangler secret put CF_TURN_KEY_ID
npx wrangler secret put CF_TURN_KEY_SECRET
```

## On your own VM

```
npm install
npm run node
```

See the comments at the top of `node/server.ts` for settings.
