/**
 * cyber-security-audit, ported from a legacy `smithers-orchestrator` TSX
 * workflow to Smithers Flows.
 *
 * scope policy → threat-model scoping → commit-history intake → audit intake →
 * asset and architecture map → map quality gate → threat model → automated
 * evidence → manual review → per-finding validation → validation summary →
 * audit report → quality gate → write the report file.
 *
 * The legacy file was 2,356 lines: a render body that recomputed thirteen
 * `ctx.outputMaybe` reads per tick, with every helper, prompt, and task body
 * inline. The helpers and bodies moved to `lib/cyber.ts` and
 * `lib/cyber-steps.ts` — none of them needed a renderer — and what is left here
 * is the shape.
 *
 * Two legacy nodes have direct expressions:
 *
 * - `<MergeQueue id="finding-validation-jobs" maxConcurrency>` → `Node.all` over
 *   one step per candidate finding. The queue existed to bound concurrency;
 *   that is the engine's business, and the fan-out is what the plan records.
 * - `noRetry` on every task → nothing. A flows action retries only under a
 *   policy the host applies, so "do not retry" is the default rather than an
 *   attribute.
 */
import * as AgentAction from "@smthrs/agent/AgentAction"
import { Action, Flow, Interpreter } from "@smthrs/flow"
import { Node } from "@smthrs/plan"
import { Effect, Layer, Schema } from "effect"

import { findingValidationId } from "../lib/cyber.ts"
import {
  assetArchitectureMapPrompt,
  assetMapQuality as assetMapQualityStep,
  auditIntakePrompt,
  auditReportPrompt,
  automatedEvidencePrompt,
  commitHistoryIntake as commitHistoryIntakeStep,
  findingValidationPrompt,
  findingValidationSummary as findingValidationSummaryStep,
  manualReviewPrompt,
  qualityGate as qualityGateStep,
  scopePolicy as scopePolicyStep,
  threatModelPrompt,
  threatModelScoping as threatModelScopingStep,
  writeReportFile as writeReportFileStep,
  type AuditState,
} from "../lib/cyber-steps.ts"
import { seats } from "./seats.ts"

/**
 * The audit's values travel as opaque data.
 *
 * Every shape is declared in `lib/cyber.ts` as the zod schema it always was,
 * and the steps that fill them are deterministic or feed the next prompt
 * verbatim. Mirroring twenty nested shapes a second time would add a place to
 * drift without adding enforcement; the two shapes an agent's answer is
 * actually decoded against are declared below.
 */
const Opaque = Schema.Unknown

export const AuditInput = Schema.Struct({
  repoPath: Schema.optional(Schema.String),
  auditMode: Schema.optional(Schema.Literals(["quick", "standard", "deep"])),
  targetUrl: Schema.optional(Schema.String),
  allowActiveScanning: Schema.optional(Schema.Boolean),
  allowOutOfWorkspacePaths: Schema.optional(Schema.Boolean),
  appProfile: Schema.optional(Schema.String),
  outputDir: Schema.optional(Schema.String),
  priorityAttackVectors: Schema.optional(Schema.Array(Schema.String)),
  focusAreas: Schema.optional(Schema.Array(Schema.String)),
  repositoryContext: Schema.optional(Schema.String),
  scanCommitHistorySince: Schema.optional(Schema.String),
  validationConcurrency: Schema.optional(Schema.Number),
})

export const StatePayload = Schema.Struct({ state: Opaque })

const compute = (name: string, run: (state: AuditState) => Promise<unknown>) => {
  const action = Action.make(`ralf/cyber-audit/${name}`, {
    payload: StatePayload,
    success: Opaque,
    // Each of these reads the repository, the clock, or git.
    nondeterministic: true,
  })
  return [action, action.toLayer(({ state }) => Effect.promise(() => run(state as AuditState)))] as const
}

const [ScopePolicy, scopePolicyLayer] = compute("scope-policy", scopePolicyStep)
const [ThreatModelScoping, threatModelScopingLayer] = compute(
  "threat-model-scoping",
  threatModelScopingStep,
)
const [CommitHistoryIntake, commitHistoryLayer] = compute(
  "commit-history-intake",
  commitHistoryIntakeStep,
)
const [AssetMapQuality, assetMapQualityLayer] = compute("asset-map-quality", assetMapQualityStep)
const [ValidationSummary, validationSummaryLayer] = compute(
  "finding-validation-summary",
  findingValidationSummaryStep,
)
const [QualityGate, qualityGateLayer] = compute("quality-gate", qualityGateStep)
const [WriteReportFile, writeReportFileLayer] = compute("write-report-file", writeReportFileStep)

export {
  AssetMapQuality,
  CommitHistoryIntake,
  QualityGate,
  ScopePolicy,
  ThreatModelScoping,
  ValidationSummary,
  WriteReportFile,
}

const agentStep = (name: string, prompt: (state: AuditState) => string, teaching: string) =>
  AgentAction.make(`ralf/cyber-audit/${name}`, {
    payload: StatePayload,
    output: Opaque,
    seat: seats.smartTool,
    system: [teaching],
    prompt: ({ state }) => prompt(state as AuditState),
  })

export const AuditIntake = agentStep(
  "audit-intake",
  auditIntakePrompt,
  "You run the intake phase of a defensive security audit, read-only, citing file:line evidence.",
)

export const AssetArchitectureMap = agentStep(
  "asset-architecture-map",
  assetArchitectureMapPrompt,
  "You map the assets and architecture the audit will reason about, from the repository only.",
)

export const ThreatModel = agentStep(
  "threat-model",
  threatModelPrompt,
  "You build the threat model against the mapped assets, with CIA impact per threat.",
)

export const AutomatedEvidence = agentStep(
  "automated-evidence",
  automatedEvidencePrompt,
  "You gather automated evidence with read-only commands and record every command you ran.",
)

export const ManualReview = agentStep(
  "manual-review",
  manualReviewPrompt,
  "You review manually for what the automated pass cannot see, and cite exact local evidence.",
)

export const ValidateFinding = AgentAction.make("ralf/cyber-audit/validate-finding", {
  payload: { state: Opaque, jobId: Schema.String, finding: Opaque },
  output: Opaque,
  seat: seats.smartTool,
  system: [
    "You validate one candidate finding. Try to falsify it before confirming it, and never run an active probe.",
  ],
  prompt: ({ finding, jobId, state }) =>
    findingValidationPrompt(state as AuditState, { id: jobId, finding }),
})

export const AuditReport = agentStep(
  "audit-report",
  auditReportPrompt,
  "You write the audit report from the validated findings and the evidence behind them.",
)

/**
 * The state each step reads.
 *
 * The legacy body rebuilt this from thirteen `ctx.outputMaybe` calls on every
 * render tick. Here it is threaded forward explicitly, and this action is the
 * join that assembles it — one keyed node, so what a step was given is
 * recorded.
 */
export const Extend = Action.make("ralf/cyber-audit/state", {
  payload: { state: Opaque, patch: Opaque },
  success: Opaque,
})

export const extendLayer = Extend.toLayer(({ patch, state }) =>
  Effect.succeed({ ...(state as object), ...(patch as object) })
)

export const computeLayers = Layer.mergeAll(
  scopePolicyLayer,
  threatModelScopingLayer,
  commitHistoryLayer,
  assetMapQualityLayer,
  validationSummaryLayer,
  qualityGateLayer,
  writeReportFileLayer,
  extendLayer,
)

/** The candidate findings the manual review produced, as validation jobs. */
export const validationJobsOf = (state: unknown): ReadonlyArray<{ id: string; index: number; finding: unknown }> => {
  const review = (state as { manualReview?: { validatedFindings?: unknown[] } }).manualReview
  const findings = Array.isArray(review?.validatedFindings) ? review.validatedFindings : []
  return findings.map((finding, index) => ({
    id: findingValidationId(finding as never, index),
    index,
    finding,
  }))
}

/**
 * The validation phase and the tail.
 *
 * How many findings there are is only known once the manual review answers, and
 * a body plans from *its own payload* — so the fan-out lives in a second flow
 * invoked with `.child()`. That is exactly the boundary the legacy
 * `<MergeQueue>` drew, made explicit: one node in the parent, its own execution
 * and journal here, and a plan whose width is this run's finding count.
 */
export const ValidationPhase = Flow.make("ralf/cyber-security-audit/validation", {
  payload: StatePayload,
  success: Opaque,
  error: AgentAction.AgentFailure,
  body: ({ state }) => {
    const jobs = validationJobsOf(state)
    const validated = jobs.length === 0
      ? Node.succeed({})
      : Node.all(
        Object.fromEntries(
          jobs.map((job) => [
            job.id,
            ValidateFinding.call({ state, jobId: job.id, finding: job.finding }),
          ]),
        ) as Record<string, Node.Node<unknown, AgentAction.AgentFailure, any>>,
      )
    return validated.pipe(
      Node.andThen((results) =>
        Extend.call({
          state,
          patch: {
            validationJobs: jobs.map((job) => ({
              ...job,
              result: (results as Record<string, unknown>)[job.id],
            })),
          },
        })
      ),
      Node.andThen((withJobs) =>
        ValidationSummary.call({ state: withJobs }).pipe(
          Node.andThen((validationSummary) =>
            Extend.call({ state: withJobs, patch: { validationSummary } })
          ),
        )
      ),
      Node.andThen((withSummary) =>
        AuditReport.call({ state: withSummary }).pipe(
          Node.andThen((auditReport) => Extend.call({ state: withSummary, patch: { auditReport } })),
        )
      ),
      Node.andThen((withReport) =>
        QualityGate.call({ state: withReport }).pipe(
          Node.andThen((qualityGate) => Extend.call({ state: withReport, patch: { qualityGate } })),
        )
      ),
      Node.andThen((withGate) => WriteReportFile.call({ state: withGate })),
    )
  },
})

export const CyberSecurityAudit = Flow.make("ralf/cyber-security-audit", {
  payload: AuditInput,
  success: Opaque,
  error: AgentAction.AgentFailure,
  body: (input) => {
    const seed: unknown = { input, runId: "cyber-security-audit" }
    const step = (
      state: Action.PlannedPayload<unknown>,
      key: string,
      node: (state: Action.PlannedPayload<unknown>) => Node.Node<unknown, AgentAction.AgentFailure, any>,
    ) =>
      node(state).pipe(Node.andThen((value) => Extend.call({ state, patch: { [key]: value } })))

    return ScopePolicy.call({ state: seed }).pipe(
      Node.andThen((scopePolicy) =>
        Extend.call({ state: seed, patch: { scopePolicy } }).pipe(
          Node.andThen((s1) => step(s1, "scoping", (s) => ThreatModelScoping.call({ state: s }))),
          Node.andThen((s2) =>
            // The legacy `commitHistoryReady` guard: only scan history when the
            // caller asked for a window.
            (input.scanCommitHistorySince ?? "") === ""
              ? Node.succeed(s2)
              : step(s2, "commitHistory", (s) => CommitHistoryIntake.call({ state: s }))
          ),
          Node.andThen((s3) => step(s3, "intake", (s) => AuditIntake.call({ state: s }))),
          Node.andThen((s4) =>
            step(s4, "assetArchitectureMap", (s) => AssetArchitectureMap.call({ state: s }))
          ),
          Node.andThen((s5) => step(s5, "assetMapQuality", (s) => AssetMapQuality.call({ state: s }))),
          Node.andThen((s6) => step(s6, "threatModel", (s) => ThreatModel.call({ state: s }))),
          Node.andThen((s7) => step(s7, "evidence", (s) => AutomatedEvidence.call({ state: s }))),
          Node.andThen((s8) => step(s8, "manualReview", (s) => ManualReview.call({ state: s }))),
          Node.andThen((s9) => ValidationPhase.child({ state: s9 })),
        )
      ),
    )
  },
})

export const cyberSecurityAuditRegistration = Layer.mergeAll(
  Interpreter.layer(CyberSecurityAudit),
  Interpreter.layer(ValidationPhase),
  computeLayers,
)

export default CyberSecurityAudit
