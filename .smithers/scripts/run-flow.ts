/**
 * Run one of the pack's flows.
 *
 * `smithers workflow run <name> --run-id <id> --input <json>` is gone with the
 * CLI. This is the same three arguments against this pack's own host, and it
 * prints the flow's result — which is the value the legacy `smithers output
 * <run> final-output --json` had to go and fetch from a table.
 *
 *     node --experimental-strip-types scripts/run-flow.ts <flow> <run-id> <input-json>
 */
import { Effect } from "effect"

import {
  BugRegressionAudit,
  BugRegressionAuditPr,
  CyberSecurityAudit,
  HelloWorld,
  ImageGeneration,
  LighthouseCheck,
  durableHost,
} from "../flows/index.ts"

const flows = {
  "hello-world": HelloWorld,
  "smithers-image-generation": ImageGeneration,
  "bug-regression-audit": BugRegressionAudit,
  "bug-regression-audit-pr": BugRegressionAuditPr,
  "lighthouse-check": LighthouseCheck,
  "cyber-security-audit": CyberSecurityAudit,
} as const

const [, , name, runId, inputJson] = process.argv
const flow = flows[name as keyof typeof flows]

if (flow === undefined || !runId) {
  console.error(`usage: run-flow <${Object.keys(flows).join("|")}> <run-id> [input-json]`)
  process.exit(1)
}

const dbPath = process.env.RALF_DB ?? "flows.db"

const result = await Effect.runPromise(
  (flow as {
    execute: (payload: unknown, options: { executionId: string }) => Effect.Effect<unknown, unknown, unknown>
  })
    .execute(inputJson ? JSON.parse(inputJson) : {}, { executionId: runId })
    .pipe(Effect.provide(durableHost(dbPath)), Effect.scoped) as Effect.Effect<unknown>,
)

console.log(JSON.stringify(result, null, 2))
