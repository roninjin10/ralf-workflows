# Migration: `smithers-orchestrator` JSX → Smithers Flows

Six TSX workflows on `smithers-orchestrator ^0.27.0`, roughly 4,000 lines of
render bodies over ten legacy node types, are now typed flows on the `@smthrs/*`
packages. The pure logic — diff bundles, prompts, reports, the merge risk model,
the Lighthouse helpers, the audit gates — did not move; it was never coupled to
the renderer, and the flows name it.

## What each legacy construct became

| Legacy | Now | Why |
| --- | --- | --- |
| `createSmithers({ … })` registering a schema per output table | `Flow.make` + `Action.make` | A step's result is one journaled value, not a generated SQLite table. |
| `<Workflow>` / `<Sequence>` | the flow `body` with `Node.andThen` | The plan is built once; sequencing is a continuation. |
| `<Parallel>` | `Node.all` | Siblings in one plan; concurrency is the engine's. |
| `<Branch>` and `{cond ? <Task/> : null}` | `Node.branch` | Both arms are in the plan before anything runs. |
| `<Loop until maxIterations onMaxReached="return-last">` (×3 in lighthouse-check) | trampoline flows | Flows has no loop node — a plan is always a DAG. A round is a flow that ends by handing the next round its payload, so every attempt is a keyed node and a crash resumes at the frontier. |
| `<Ralph>` | the same | It was a loop. |
| `<Poller check maxAttempts intervalMs onTimeout="return-last">` | a bounded trampoline with `Sleep` | A durable deadline instead of a wall clock the process owns. |
| `<Timer>` | `Sleep.action` | The same. |
| `<HumanTask prompt>` | `WaitFor.action` | A durable deferred a host resolves; the run parks rather than polls. |
| `<MergeQueue maxConcurrency>` | `Node.all`, or `Node.andThen` when the queue existed to serialise | The queue bounded concurrency; the plan records the fan-out and the engine decides how many run at once. |
| `<Subflow mode="childRun">` | `Flow.child(...)` | The same boundary: one node in the caller, its own execution and journal in the callee — with the output typed instead of matched by table name. |
| `<CheckSuite>` | a `check-evidence` action | The legacy file already carried a comment saying the composite's text output was not schema-compatible and that the real path was the compute task beside it. Only the compute task survived. |
| `<ClassifyAndRoute>` | the classifier action plus a `Node.all` of category reviews | A classify-then-fan-out is a step and a fan-out. |
| `<GatherAndSynthesize>` | `Node.all` over the sources, then a synthesis step | The same. |
| `<Panel panelists moderator>` | `Node.all` of the panelists, then the moderator | The same. |
| `<Debate proposer opponent judge rounds>` | `Node.all` of two argument steps, then a verdict step | `rounds` looped internally; a second round would be a trampoline, and the pack never used one, so the port does not invent it. |
| `ctx.outputMaybe` / `ctx.latest` re-read per render tick | carried payloads | State moves forward explicitly. In the cyber audit that replaced thirteen reads per tick; in lighthouse-check it replaced slot-indexed node ids. |
| `noRetry` on every task | nothing | A flows action retries only under a policy the host applies, so "do not retry" is the default. |
| `agents.ts` constructing a `CodexAgent` | `flows/seats.ts` | Steps declare a seat id; the host's `SeatResolver` decides what it is. The three pools all pointed at the same agent and still do. |
| `preload.ts` (`mdxPlugin`) and `smithers.config.ts` | deleted | No MDX to compile and no CLI to configure. |
| `smithers workflow run <name>` in the smoke script | `.smithers/scripts/run-flow.ts` | A flow is a value. The runner prints the flow's result, which is what the follow-up `smithers output <run> final-output --json` had to fetch from a table. |

## Where a fan-out's width is decided

Three of these workflows fan out over something an earlier step answered: the
bug audit's hunters (from the classifier), the cyber audit's finding validations
(from the manual review), and the lighthouse plan's slots. A flows body plans
from *its own payload*, and a planned handle cannot be computed with — so each
of those phases is a child flow that receives the answer as a concrete value and
plans its own width. That is the same boundary the legacy composites drew once
the render loop had a value to read; making it a child flow is what states it.

## Schemas

`effect/Schema` mirrors live in `flows/audit-schemas.ts`, `flows/pr-schemas.ts`,
and `flows/lighthouse-schemas.ts` for the shapes an agent's answer is decoded
against. The zod schemas stay where they are: the components and libraries are
engine-free and their own tests type against them. Shapes that only travel
between deterministic steps — diff bundles, target plans, Lighthouse runs — are
declared `Schema.Unknown` rather than mirrored a second time, because a second
copy of a twenty-field shape is a place to drift without adding enforcement.

The zod `.default(...)` calls have no counterpart in the mirrors. A default was
how the legacy engine tolerated a short answer; flows decodes against the
declared contract and issues one correction re-prompt.

## Dependencies

`smithers-orchestrator`, React, and the MDX types are gone. The pack depends on
`@smthrs/flow`, `@smthrs/agent`, `@smthrs/engine`, `@smthrs/engine-store`,
`@smthrs/flows`, `@smthrs/plan`, `@smthrs/kernel`, `@smthrs/model`,
`@smthrs/registry`, and `effect`. `zod` stays for the component and library
schemas. Those engine packages are unpublished, so the manifest pins them by
`file:` path to a local Smithers Flows checkout. `tsconfig.json` no longer
configures JSX.

## Verification

`npm run typecheck` over the whole pack and `npm test` — 28 vitest tests: the
seat table, hello-world end to end and as a plan, the image generation defaults
and plan, the audit's six selection rules (quick-mode category ranking, hunter
sets per mode, the no-classification fallback, context sources, the panel and
route gates, and the check-command list), the audit planning a debate in
standard mode and a single skeptic pass in quick mode, the deep panel appearing
only in deep mode, one context step per active source, plan stability, the PR
audit planning both refusals and the child audit, the cyber audit scanning
commit history only when asked and deriving its validation jobs from the manual
review, the lighthouse bounds and its base-URL reader, and the pack's existing
Lighthouse config suite.
