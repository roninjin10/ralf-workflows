import { NodeCrypto } from "@effect/platform-node"
import { FlowEngine } from "@smthrs/engine"
import { Action, Graph } from "@smthrs/flow"
import { Effect, Layer } from "effect"
import { describe, expect, it } from "vitest"

import {
  activeContextSources,
  activeHunters,
  checkCommands,
  needsDeepPanel,
  needsRouteReviews,
  quickHunterCategories,
} from "../flows/audit-selection.ts"
import { BugRegressionAudit, HuntPhase } from "../flows/bug-regression-audit.ts"
import { BugRegressionAuditPr } from "../flows/bug-regression-audit-pr.ts"
import { CyberSecurityAudit, validationJobsOf } from "../flows/cyber-security-audit.ts"
import { Greet, HelloWorld, helloWorldRegistration } from "../flows/hello-world.ts"
import { DEFAULTS, ImageGeneration } from "../flows/image-generation.ts"
import {
  MAX_IMPLEMENTATION_ROUNDS,
  MAX_PLAN_REVIEWS,
  MAX_REPORT_REVIEWS,
  READINESS_ATTEMPTS,
  localBaseUrl,
} from "../flows/lighthouse-check.ts"
import { seats } from "../flows/seats.ts"

const run = <A, E, R>(effect: Effect.Effect<A, E, R>): Promise<A> =>
  Effect.runPromise(effect as unknown as Effect.Effect<A, E, never>)

const host = <A, E, R>(layer: Layer.Layer<A, E, R>) =>
  layer.pipe(
    Layer.provideMerge(Action.layerImplementations),
    Layer.provideMerge(FlowEngine.layerMemory),
    Layer.provideMerge(NodeCrypto.layer),
  ) as unknown as Layer.Layer<never>

const actionsOf = (graph: unknown) =>
  Graph.nodes(graph as never)
    .filter((node) => node.ast._tag === "ActionCall")
    .map((node) => (node.ast as { action: string }).action)

describe("seats", () => {
  it("keeps one Codex seat behind the three legacy pools", () => {
    expect(seats.cheapFast).toBe("openai:gpt-5.3-codex")
    expect(seats.smart).toBe(seats.cheapFast)
    expect(seats.smartTool).toBe(seats.cheapFast)
  })
})

describe("hello-world", () => {
  it("returns the fixed greeting", async () => {
    const result = await run(
      HelloWorld.execute({}, { executionId: "hello-1" }).pipe(
        Effect.orDie,
        Effect.provide(host(helloWorldRegistration)),
      ),
    )
    expect(result).toEqual({ message: "Hello World" })
  })

  it("is one action", () => {
    expect(actionsOf(Graph.build(HelloWorld, {}))).toEqual(["ralf/hello-world/greet"])
  })
})

describe("image generation", () => {
  it("keeps the legacy defaults and plans one step", () => {
    expect(DEFAULTS.outputDir).toBe(".smithers/image-generations/latest")
    expect(actionsOf(Graph.build(ImageGeneration, {}))).toEqual([
      "ralf/image-generation/generate",
    ])
  })
})

describe("the audit's selection rules", () => {
  const classification = {
    classifications: [
      { category: "correctness", riskLevel: "low" as const },
      { category: "security-permissions", riskLevel: "high" as const },
      { category: "state-data", riskLevel: "medium" as const },
      { category: "api-contract", riskLevel: "low" as const },
      { category: "test-gap", riskLevel: "high" as const },
    ],
  }

  it("ranks quick mode's categories by risk and drops the non-hunting ones", () => {
    expect(quickHunterCategories(classification)).toEqual([
      "security-permissions",
      "state-data",
      "correctness",
    ])
  })

  it("hunts everything in deep mode and adds correctness in standard mode", () => {
    expect(activeHunters("deep", classification).length).toBeGreaterThan(
      activeHunters("quick", classification).length,
    )
    const standard = activeHunters("standard", classification).map((hunter) => hunter.category)
    expect(standard).toContain("correctness")
  })

  it("falls back to every hunter when nothing was classified", () => {
    expect(activeHunters("standard", null).length).toBeGreaterThan(0)
  })

  it("skips the runtime context source in quick mode only", () => {
    expect(activeContextSources("quick")).not.toContain("runtime")
    expect(activeContextSources("standard")).toContain("runtime")
  })

  it("convenes the panel only in deep mode, and routes only outside quick mode", () => {
    expect([needsDeepPanel("deep"), needsDeepPanel("standard")]).toEqual([true, false])
    expect([needsRouteReviews("quick"), needsRouteReviews("standard")]).toEqual([false, true])
  })

  it("always runs `git diff --check` first and de-duplicates the rest", () => {
    expect(checkCommands(["bun test", "git diff --check"])).toEqual([
      "git diff --check",
      "bun test",
    ])
  })
})

const huntPayload = (mode: "quick" | "standard" | "deep") => ({
  input: { auditMode: mode },
  intake: {},
  mode,
  changeMap: { summary: "", changedFiles: [], crossFileRisks: [], testSurface: [], likelyBlastRadius: [], assumptions: [], limitations: [] },
  rules: { appliedRules: [], antiRules: [], priorAcceptedPatterns: [], priorDismissedPatterns: [], memoryLimitations: [] },
  classification: {
    classifications: [{ itemId: "a", category: "correctness", reason: "", riskLevel: "high", changedFiles: [], reviewFocus: [] }],
    skippedItems: [],
  },
  bundle: { summary: "", filesRead: [], callsites: [], tests: [], contracts: [], runtimeSurfaces: [], highRiskAreas: [], limitations: [] },
  checks: { summary: "", commandsRun: [], skippedCommands: [], limitations: [] },
})

describe("the bug-regression audit plan", () => {
  it("debates in standard mode and takes one skeptic pass in quick mode", () => {
    const standard = actionsOf(Graph.build(HuntPhase, huntPayload("standard") as never))
    expect(standard).toContain("ralf/bug-audit/validator-argument")
    expect(standard).toContain("ralf/bug-audit/validator-verdict")

    const quick = actionsOf(Graph.build(HuntPhase, huntPayload("quick") as never))
    expect(quick).toContain("ralf/bug-audit/validator-quick")
    expect(quick).not.toContain("ralf/bug-audit/validator-argument")
  })

  it("convenes the deep panel only in deep mode", () => {
    expect(actionsOf(Graph.build(HuntPhase, huntPayload("deep") as never))).toContain(
      "ralf/bug-audit/deep-panel",
    )
    expect(actionsOf(Graph.build(HuntPhase, huntPayload("standard") as never))).not.toContain(
      "ralf/bug-audit/deep-panel",
    )
  })

  it("hands the hunt fan-out to a child flow, whose width is the classifier's answer", () => {
    const deep = actionsOf(Graph.build(HuntPhase, huntPayload("deep") as never))
    const quick = actionsOf(Graph.build(HuntPhase, huntPayload("quick") as never))
    const hunts = (actions: string[]) => actions.filter((action) => action === "ralf/bug-audit/hunter").length
    expect(hunts(deep)).toBeGreaterThan(hunts(quick))
  })

  it("gathers one context step per source the mode uses", () => {
    const quick = Graph.nodes(Graph.build(BugRegressionAudit, { auditMode: "quick" })).filter(
      (node) => node.ast._tag === "ActionCall" && (node.ast as { action: string }).action ===
        "ralf/bug-audit/context-gather",
    )
    expect(quick).toHaveLength(activeContextSources("quick").length)
  })

  it("is stable across builds", () => {
    const shape = () => actionsOf(Graph.build(BugRegressionAudit, { auditMode: "standard" }))
    expect(shape()).toEqual(shape())
  })
})

describe("the PR audit plan", () => {
  it("plans both refusals and the child audit before anything runs", () => {
    const graph = Graph.build(BugRegressionAuditPr, { pr: "owner/repo#1" })
    const actions = actionsOf(graph)
    expect(actions).toContain("ralf/pr-audit/resolve-pr")
    expect(actions).toContain("ralf/pr-audit/failed-output")
    expect(actions).toContain("ralf/pr-audit/publish")
    // The audit is a child boundary: one FlowCall node, not a spliced body.
    expect(
      Graph.nodes(graph).filter((node) => node.ast._tag === "FlowCall").length,
    ).toBeGreaterThanOrEqual(2)
  })
})

describe("the cyber audit plan", () => {
  it("scans commit history only when a window is given", () => {
    const withHistory = actionsOf(
      Graph.build(CyberSecurityAudit, { scanCommitHistorySince: "2026-01-01" }),
    )
    expect(withHistory).toContain("ralf/cyber-audit/commit-history-intake")
    expect(actionsOf(Graph.build(CyberSecurityAudit, {}))).not.toContain(
      "ralf/cyber-audit/commit-history-intake",
    )
  })

  it("hands the validation fan-out to a child flow, whose width is the finding count", () => {
    expect(validationJobsOf({ manualReview: { validatedFindings: [{ title: "a" }, { title: "b" }] } }))
      .toHaveLength(2)
    expect(validationJobsOf({})).toHaveLength(0)
  })
})

describe("the lighthouse check", () => {
  it("keeps the legacy poller and loop bounds", () => {
    expect([READINESS_ATTEMPTS, MAX_PLAN_REVIEWS, MAX_IMPLEMENTATION_ROUNDS, MAX_REPORT_REVIEWS])
      .toEqual([3, 5, 3, 2])
  })

  it("reads the local base URL out of the opaque draft plan", () => {
    expect(localBaseUrl({ local: { baseUrl: "http://localhost:3000" } })).toBe(
      "http://localhost:3000",
    )
    expect(localBaseUrl({})).toBe("")
  })
})
