# Personal relay server

A small personal server for staying in touch with friends: it connects devices, relays live messages and calls, and stores nothing by default. Everything it passes is end-to-end encrypted; without a key it answers 404.

## Deploy (free)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/loveCapi26/edge-worker)

1. Press the button, sign in to Cloudflare and press **Deploy**.
2. Open the address of the new worker: it shows one page with a button back to the app, and the app claims the server for you (only once, within a day after deploying).

Runs on the Cloudflare free plan (Workers + one Durable Object). Request logs are off.

## Updates

New servers update themselves: `.github/workflows/update.yml` takes the template's code right after it is added, once a day, and when you press **Run workflow** on the **Actions** tab, commits it, and Cloudflare deploys it. The worker's name (its address), secrets and stored data stay as they are.

A server deployed before this file existed gets it once: on GitHub, in your server's repository, **Add file → Create new file**, name it `.github/workflows/update.yml`, paste the content of [this file](https://github.com/loveCapi26/edge-worker/blob/main/.github/workflows/update.yml), **Commit changes**. It runs at once. The Capi app does this for you: «Сервер для зв’язку → Оновити сервер» opens the file already filled in.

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
