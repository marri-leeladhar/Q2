# Q2 - Idempotency / Auth-Ordering Attack (Node.js: Express + axios)

## Setup (Windows PowerShell or Mac)
```
node -v          # v20+
cd q2-idempotency
npm install
```

## Run both modes with one command
```
npm run demo
```
Expected: vulnerable -> exit 1 + HIGH-RISK report; secure -> exit 0; final line `EXPECTED BEHAVIOUR CONFIRMED`.

## Run manually (two terminals) - good for the video
Terminal 1: `npm run server:vulnerable`   (or `npm run server:secure`)
Terminal 2: `npm test`
Exit code 1 = vulnerability found, 0 = hardened. Stop the server (Ctrl+C) before switching modes (port 4000).

## Files
```
q2-idempotency/
|-- server.js        Express API, MODE flag, auth + idempotency middleware
|-- attack-test.js   POST -> PUT(+SHA-256 key) -> token-stripped replay -> assertions
|-- run-both.js      starts each mode, runs attack, prints summary
|-- logs/            created at runtime: execution.log, security-report.log
`-- package.json
```

## The flaw in one line
`PUT /booking/:id` runs `[idempotency, auth]` in vulnerable mode and `[auth, idempotency]` in secure mode (see `putChain` in server.js).
