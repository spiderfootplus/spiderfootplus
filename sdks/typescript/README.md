# spiderfootplus-client (TypeScript)

A typed TypeScript/JavaScript client for the
[Spiderfootplus](https://spiderfootplus.com) REST API, the one
`spiderfootplus serve` exposes. No dependencies: it uses the global `fetch`
(Node 18+, Bun, Deno). ESM only. Browsers are
not supported: the server refuses cross-origin requests.

```sh
cd sdks/typescript && npm install && npm run build   # from a checkout of the repository
npm install /path/to/spiderfootplus/sdks/typescript  # then, in your project
```

```ts
import { Client } from "spiderfootplus-client";

const sfp = new Client(); // SPIDERFOOTPLUS_URL (default http://127.0.0.1:5001), SPIDERFOOTPLUS_API_TOKEN

const scan = await sfp.startScan({ target: "example.com", use_case: "passive" });
for await (const event of sfp.stream(scan.id)) {
  console.log(event.event_type, event.data); // live, until the scan ends
}

const done = await sfp.wait(scan.id);
console.log(done.status, (await sfp.grade(scan.id)).grade);
for (const f of await sfp.correlations(scan.id)) console.log(f.risk, f.title);
```

Start the server with `spiderfootplus serve`; it prints the API token. Use
only against assets you own or are authorised in writing to test.

## Methods

| Area | Methods |
| --- | --- |
| Server | `version`, `openapi`, `server`, `modules`, `eventTypes`, `rules` |
| Scans | `classify`, `scans`, `startScan`, `scan`, `deleteScan`, `stop`, `pause`, `resume`, `wait` |
| Results | `events`, `iterEvents`, `stream`, `summary`, `correlations`, `grade`, `diff`, `export`, `logs` |
| API keys | `keys`, `setKey`, `deleteKey` (keys are never returned) |
| Monitors | `monitors`, `createMonitor`, `monitor`, `updateMonitor`, `deleteMonitor`, `runMonitor`, `monitorRuns`, `testMonitor` |
| Tokens | `tokens`, `createToken`, `deleteToken` (with the server's own token) |
| Other | `health`, `checkHealth`, `cloud`, `push` |

Errors reject with `ApiError` (`.status`, and the server's message in
`.detail`). Field names follow the API (`event_type`, `use_case`, …).
