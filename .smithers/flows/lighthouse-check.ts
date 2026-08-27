/**
 * lighthouse-check, ported from a legacy `smithers-orchestrator` TSX workflow
 * to Smithers Flows.
 *
 * plan the targets → wait for the local server → baseline runs → review the
 * codebase → draft and review a remediation plan until a gate says go →
 * implement, verify, and review until the reviewers approve → re-run and
 * compare → draft and review the final report.
 *
 * The legacy file was a 577-line render body over four legacy nodes that flows
 * does not have. Each has a direct expression:
 *
 * - `<Poller check maxAttempts intervalMs onTimeout="return-last">` → a bounded
 *   trampoline with `Sleep` between attempts, so the wait is durable rather
 *   than a wall clock the process owns.
 * - `<HumanTask prompt>` → `WaitFor.action`, a durable deferred a host resolves;
 *   the run parks instead of polling.
 * - `<Loop until maxIterations onMaxReached="return-last">` × 3 → three
 *   trampolines, each carrying its round's state in the payload rather than
 *   re-reading five `ctx.outputMaybe` values per tick and indexing node ids by
 *   slot number.
 * - `<MergeQueue maxConcurrency={1}>` → `Node.andThen`. The queue existed to
 *   serialise two Lighthouse runs; sequencing is what a continuation is.
 */
import * as AgentAction from "@smthrs/agent/AgentAction"
import { Action, Flow, Interpreter, Sleep, WaitFor } from "@smthrs/flow"
import { Node } from "@smthrs/plan"
import { Effect, Layer, Schema } from "effect"

import {
  buildAndWriteFinalReportDraft,
  checkServerReady,
  codebaseReviewPrompt,
  coerceLighthouseInput,
  compareLighthouseSummaries,
  createTargetPlan,
  determineApprovalPolicy,
  evaluatePlanGate,
  finalReportReviewPrompt,
  humanApprovalPrompt,
  implementationModeratorPrompt,
  implementationPrompt,
  implementationReviewerPrompt,
  mergeLocalRuntimeInput,
  planModeratorPrompt,
  planReviewerPrompt,
  remediationPlanPrompt,
  runLighthouseTarget,
  runVerification,
  summarizeLighthouseRuns,
} from "../lib/lighthouse"
import {
  ApprovalPolicy,
  CodebaseReview,
  FinalReport,
  FinalReportReview,
  HumanApproval,
  ImplementationResult,
  ImplementationReview,
  LighthouseComparison,
  LighthouseInput,
  Opaque,
  PanelistReview,
  PlanGate,
  PlanReview,
  RemediationPlan,
  VerificationResult,
} from "./lighthouse-schemas.ts"
import { seats } from "./seats.ts"

/** The legacy `<Poller maxAttempts={3} intervalMs={1000}>`. */
export const READINESS_ATTEMPTS = 3
export const READINESS_INTERVAL_MS = 1000
/** The legacy `<Loop maxIterations>` bounds. */
export const MAX_PLAN_REVIEWS = 5
export const MAX_IMPLEMENTATION_ROUNDS = 3
export const MAX_REPORT_REVIEWS = 2
/** The gate a host resolves when the plan needs a person. */
export const APPROVAL_GATE = "lighthouse-plan-approval"
/** The gate a host resolves when the local server never came up. */
export const RUNTIME_GATE = "lighthouse-local-runtime"

// ── Deterministic steps ─────────────────────────────────────────────────
// Every one of these reads or drives the world, so none may be replayed.

const io = { nondeterministic: true } as const

export const PlanTargets = Action.make("ralf/lighthouse/target-plan-draft", {
  payload: { input: LighthouseInput },
  success: Opaque,
  ...io,
})

export const CheckReady = Action.make("ralf/lighthouse/local-readiness", {
  payload: { baseUrl: Schema.String },
  success: Schema.Struct({ ready: Schema.Boolean, detail: Schema.String }),
  ...io,
})

export const FinalizePlan = Action.make("ralf/lighthouse/target-plan", {
  payload: { input: LighthouseInput, runtime: Schema.NullOr(Opaque) },
  success: Opaque,
  ...io,
})

export const RunLighthouse = Action.make("ralf/lighthouse/run", {
  payload: { plan: Opaque, target: Schema.Literals(["local", "prod"]), phase: Schema.String },
  success: Opaque,
  ...io,
})

export const Summarize = Action.make("ralf/lighthouse/summary", {
  payload: { target: Schema.Literals(["local", "prod"]), phase: Schema.String, runs: Schema.Array(Opaque) },
  success: Opaque,
  ...io,
})

export const Verify = Action.make("ralf/lighthouse/verification", {
  payload: { plan: Opaque },
  success: VerificationResult,
  ...io,
})

export const Compare = Action.make("ralf/lighthouse/compare", {
  payload: { before: Opaque, after: Opaque },
  success: LighthouseComparison,
})

export const DecideApproval = Action.make("ralf/lighthouse/approval-policy", {
  payload: { targetPlan: Opaque, plan: RemediationPlan, review: PlanReview },
  success: ApprovalPolicy,
})

export const DecideGate = Action.make("ralf/lighthouse/plan-gate", {
  payload: {
    review: PlanReview,
    policy: ApprovalPolicy,
    approval: Schema.NullOr(HumanApproval),
  },
  success: PlanGate,
})

export const WriteReport = Action.make("ralf/lighthouse/final-report", {
  payload: { draft: Opaque },
  success: FinalReport,
  ...io,
})

export const computeLayers = Layer.mergeAll(
  PlanTargets.toLayer(({ input }) =>
    Effect.sync(() => createTargetPlan(coerceLighthouseInput(input)) as never)
  ),
  CheckReady.toLayer(({ baseUrl }) =>
    Effect.promise(async () => {
      const result = await checkServerReady(baseUrl)
      return { ready: Boolean((result as { ready?: boolean }).ready), detail: JSON.stringify(result) }
    })
  ),
  FinalizePlan.toLayer(({ input, runtime }) =>
    Effect.sync(() => mergeLocalRuntimeInput(coerceLighthouseInput(input), runtime as never) as never)
  ),
  RunLighthouse.toLayer(({ phase, plan, target }) =>
    Effect.promise(() => runLighthouseTarget(plan as never, target, phase as never) as never)
  ),
  Summarize.toLayer(({ phase, runs, target }) =>
    Effect.promise(() => summarizeLighthouseRuns(target, phase as never, [...runs] as never) as never)
  ),
  Verify.toLayer(({ plan }) => Effect.promise(() => runVerification(plan as never) as never)),
  Compare.toLayer(({ after, before }) =>
    Effect.sync(() => compareLighthouseSummaries(before as never, after as never) as never)
  ),
  DecideApproval.toLayer(({ plan, review, targetPlan }) =>
    Effect.sync(() =>
      determineApprovalPolicy(targetPlan as never, plan as never, review as never) as never
    )
  ),
  DecideGate.toLayer(({ approval, policy, review }) =>
    Effect.sync(() =>
      evaluatePlanGate(review as never, policy as never, approval as never) as never
    )
  ),
  WriteReport.toLayer(({ draft }) =>
    Effect.promise(() => buildAndWriteFinalReportDraft(draft as never) as never)
  ),
)

// ── Model steps ─────────────────────────────────────────────────────────

const agentStep = <Output extends Schema.Top>(
  name: string,
  output: Output,
  prompt: (context: never) => string,
  teaching: string,
) =>
  AgentAction.make(`ralf/lighthouse/${name}`, {
    payload: { context: Schema.Unknown },
    output,
    seat: seats.smartTool,
    system: [teaching],
    prompt: ({ context }) => prompt(context as never),
  })

export const ReviewCodebase = agentStep(
  "codebase-review",
  CodebaseReview,
  (context: never) => {
    const { plan, prodSummary, summary } = context as never as {
      plan: unknown
      summary: unknown
      prodSummary: unknown
    }
    return codebaseReviewPrompt(plan as never, summary as never, prodSummary as never)
  },
  "You read a repository against a Lighthouse report and name the likely root causes, with files.",
)

export const DraftPlan = agentStep(
  "draft-remediation-plan",
  RemediationPlan,
  (context: never) => remediationPlanPrompt(context as never),
  "You turn Lighthouse evidence and a codebase review into a prioritised remediation plan.",
)

export const ReviewPlanCriticality = agentStep(
  "plan-review-criticality",
  PanelistReview,
  (context: never) => {
    const { plan, ...rest } = context as never as { plan: unknown }
    return planReviewerPrompt("criticality", plan as never, rest)
  },
  "You review a remediation plan for whether it targets what actually matters.",
)

export const ReviewPlanFit = agentStep(
  "plan-review-codebase-fit",
  PanelistReview,
  (context: never) => {
    const { plan, ...rest } = context as never as { plan: unknown }
    return planReviewerPrompt("codebase-fit", plan as never, rest)
  },
  "You review a remediation plan for whether it fits this codebase.",
)

export const ModeratePlan = agentStep(
  "plan-review-moderator",
  PlanReview,
  (context: never) => planModeratorPrompt(context as never),
  "You merge two plan reviews into one verdict and list the changes the plan still needs.",
)

export const Implement = agentStep(
  "implement-changes",
  ImplementationResult,
  (context: never) => implementationPrompt(context as never),
  "You implement an approved remediation plan and report exactly what you changed.",
)

export const ReviewImplCompleteness = agentStep(
  "implementation-review-completeness",
  PanelistReview,
  (context: never) => {
    const { implementation, ...rest } = context as never as { implementation: unknown }
    return implementationReviewerPrompt("completeness", { ...(rest as object), implementation } as never)
  },
  "You review an implementation for whether it did everything the plan asked.",
)

export const ReviewImplFit = agentStep(
  "implementation-review-codebase-fit",
  PanelistReview,
  (context: never) => {
    const { implementation, ...rest } = context as never as { implementation: unknown }
    return implementationReviewerPrompt("codebase-fit", { ...(rest as object), implementation } as never)
  },
  "You review an implementation for whether it fits this codebase.",
)

export const ModerateImpl = agentStep(
  "implementation-review-moderator",
  ImplementationReview,
  (context: never) => implementationModeratorPrompt(context as never),
  "You merge two implementation reviews into one verdict.",
)

export const ReviewReport = agentStep(
  "final-report-review",
  FinalReportReview,
  (context: never) => finalReportReviewPrompt(context as never),
  "You review the final report for accuracy and improve its markdown.",
)

/**
 * The local base URL the readiness poller waits on.
 *
 * The draft plan travels as opaque data, so the one field the flow body needs
 * from it is read here rather than mirrored into a schema.
 */
export const localBaseUrl = (draft: unknown): string => {
  const local = (draft as { local?: { baseUrl?: unknown } }).local
  return typeof local?.baseUrl === "string" ? local.baseUrl : ""
}

// ── The readiness poller ────────────────────────────────────────────────

export const ReadinessPayload = Schema.Struct({
  baseUrl: Schema.String,
  attempt: Schema.Number,
})

export const Readiness = Schema.Struct({ ready: Schema.Boolean, attempts: Schema.Number })

type ReadinessInput = Action.PlannedPayload<typeof ReadinessPayload.Type>
type ReadinessHandoff = {
  readonly to: (payload: ReadinessInput) => Node.Node<Flow.To<typeof ReadinessPayload.Type>>
}
let readinessRound: ReadinessHandoff | undefined
const nextReadinessAttempt = (payload: ReadinessInput) => {
  if (readinessRound === undefined) throw new Error("readiness round is not registered")
  return readinessRound.to(payload)
}

export const RecordReadiness = Action.make("ralf/lighthouse/readiness-result", {
  payload: Readiness,
  success: Readiness,
})

/**
 * `<Poller maxAttempts={3} intervalMs={1000} onTimeout="return-last">`.
 *
 * A bounded trampoline: each attempt checks, and a failed attempt sleeps
 * durably before handing the next one its number. Running out of attempts
 * reports "not ready" rather than failing, which is what `return-last` meant.
 */
export const LocalReadiness = Flow.make("ralf/lighthouse/local-readiness", {
  payload: ReadinessPayload,
  success: Readiness,
  error: Sleep.SleepRequestInvalid,
  body: (round) => {
    const last = round.attempt >= READINESS_ATTEMPTS
    const checked = CheckReady.call({ baseUrl: round.baseUrl })
    return last
      ? checked.pipe(
        Node.andThen((result) =>
          RecordReadiness.call({ ready: result.ready, attempts: round.attempt }).pipe(
            Node.andThen((value) => Flow.done(value)),
          )
        ),
      )
      : checked.pipe(
        Node.branch({
          if: (result) => result.ready,
          then: () =>
            RecordReadiness.call({ ready: true, attempts: round.attempt }).pipe(
              Node.andThen((value) => Flow.done(value)),
            ),
          else: () =>
            Sleep.action.call({ millis: READINESS_INTERVAL_MS }).pipe(
              Node.andThen(() =>
                nextReadinessAttempt({ baseUrl: round.baseUrl, attempt: round.attempt + 1 })
              ),
            ),
        }),
      )
  },
})

readinessRound = LocalReadiness

// ── The plan review loop ────────────────────────────────────────────────

export const PlanRoundPayload = Schema.Struct({
  targetPlan: Opaque,
  codebaseReview: CodebaseReview,
  summary: Opaque,
  prodSummary: Schema.NullOr(Opaque),
  feedback: Schema.Array(Schema.String),
  slot: Schema.Number,
  maxSlots: Schema.Number,
})

export const PlanOutcome = Schema.Struct({
  plan: RemediationPlan,
  review: PlanReview,
  gate: PlanGate,
  slots: Schema.Number,
})

type PlanRoundInput = Action.PlannedPayload<typeof PlanRoundPayload.Type>
type PlanHandoff = {
  readonly to: (payload: PlanRoundInput) => Node.Node<Flow.To<typeof PlanRoundPayload.Type>>
}
let planRound: PlanHandoff | undefined
const nextPlanSlot = (payload: PlanRoundInput) => {
  if (planRound === undefined) throw new Error("plan round is not registered")
  return planRound.to(payload)
}

export const RecordPlanOutcome = Action.make("ralf/lighthouse/plan-outcome", {
  payload: PlanOutcome,
  success: PlanOutcome,
})

/**
 * The plan review slots, as a trampoline.
 *
 * The legacy body laid five slots out statically and indexed every node id by
 * slot number, then decided per tick whether a slot should run by reading the
 * previous slot's gate. A round carries the previous gate's feedback instead,
 * so the ids stay stable and the plan for a slot is exactly the work that slot
 * does.
 */
export const PlanReviewRound = Flow.make("ralf/lighthouse/plan-review-round", {
  payload: PlanRoundPayload,
  success: PlanOutcome,
  error: Schema.Union([AgentAction.AgentFailure, WaitFor.WaitForRequestInvalid]),
  body: (round) => {
    const last = round.slot + 1 >= round.maxSlots
    const context = {
      targetPlan: round.targetPlan,
      codebaseReview: round.codebaseReview,
      summary: round.summary,
      prodSummary: round.prodSummary,
      feedback: round.feedback,
    }
    return DraftPlan.call({ context }).pipe(
      Node.andThen((plan) =>
        // The legacy `<Parallel id="plan-reviewers" maxConcurrency={2}>`.
        Node.all({
          criticality: ReviewPlanCriticality.call({ context: { ...context, plan } }),
          fit: ReviewPlanFit.call({ context: { ...context, plan } }),
        }).pipe(
          Node.andThen((panel) =>
            ModeratePlan.call({
              context: { ...context, plan, criticality: panel.criticality, codebaseFit: panel.fit },
            }).pipe(
              Node.andThen((review) =>
                DecideApproval.call({ targetPlan: round.targetPlan, plan, review }).pipe(
                  Node.branch({
                    // `<HumanTask>` only when the policy asks for a person.
                    if: (policy) => policy.requiresHumanApproval,
                    then: (policy) =>
                      WaitFor.action.call({ name: APPROVAL_GATE }).pipe(
                        Node.map((value) =>
                          typeof value === "object" && value !== null && "approved" in value
                            ? (value as typeof HumanApproval.Type)
                            : { approved: false, feedback: "no decision recorded", requiredChanges: [] }
                        ),
                        Node.andThen((approval) =>
                          DecideGate.call({ review, policy, approval })
                        ),
                      ),
                    else: (policy) => DecideGate.call({ review, policy, approval: null }),
                  }),
                  Node.branch({
                    if: (gate) => gate.ready || last,
                    then: (gate) =>
                      RecordPlanOutcome.call({ plan, review, gate, slots: round.slot + 1 }).pipe(
                        Node.andThen((outcome) => Flow.done(outcome)),
                      ),
                    else: (gate) =>
                      nextPlanSlot({
                        targetPlan: round.targetPlan,
                        codebaseReview: round.codebaseReview,
                        summary: round.summary,
                        prodSummary: round.prodSummary,
                        feedback: gate.feedbackForNextPlan,
                        slot: round.slot + 1,
                        maxSlots: round.maxSlots,
                      }),
                  }),
                )
              ),
            )
          ),
        )
      ),
    )
  },
})

planRound = PlanReviewRound

// ── The implementation review loop ──────────────────────────────────────

export const ImplRoundPayload = Schema.Struct({
  targetPlan: Opaque,
  plan: RemediationPlan,
  feedback: Schema.Array(Schema.String),
  round: Schema.Number,
  maxRounds: Schema.Number,
})

export const ImplOutcome = Schema.Struct({
  implementation: ImplementationResult,
  verification: VerificationResult,
  review: ImplementationReview,
  rounds: Schema.Number,
})

type ImplRoundInput = Action.PlannedPayload<typeof ImplRoundPayload.Type>
type ImplHandoff = {
  readonly to: (payload: ImplRoundInput) => Node.Node<Flow.To<typeof ImplRoundPayload.Type>>
}
let implRound: ImplHandoff | undefined
const nextImplRound = (payload: ImplRoundInput) => {
  if (implRound === undefined) throw new Error("implementation round is not registered")
  return implRound.to(payload)
}

export const RecordImplOutcome = Action.make("ralf/lighthouse/implementation-outcome", {
  payload: ImplOutcome,
  success: ImplOutcome,
})

/** The legacy `<Loop id="implementation-review-loop">`, as a trampoline. */
export const ImplementationRound = Flow.make("ralf/lighthouse/implementation-round", {
  payload: ImplRoundPayload,
  success: ImplOutcome,
  error: AgentAction.AgentFailure,
  body: (round) => {
    const last = round.round + 1 >= round.maxRounds
    const context = {
      targetPlan: round.targetPlan,
      remediationPlan: round.plan,
      feedback: round.feedback,
    }
    const reviewed = Implement.call({ context }).pipe(
      Node.andThen((implementation) =>
        Verify.call({ plan: round.targetPlan }).pipe(
          Node.andThen((verification) =>
            // The legacy `<Parallel id="implementation-reviewers">`.
            Node.all({
              completeness: ReviewImplCompleteness.call({
                context: { ...context, implementation, verification },
              }),
              fit: ReviewImplFit.call({ context: { ...context, implementation, verification } }),
            }).pipe(
              Node.andThen((panel) =>
                ModerateImpl.call({
                  context: {
                    ...context,
                    implementation,
                    verification,
                    completeness: panel.completeness,
                    codebaseFit: panel.fit,
                  },
                }).pipe(
                  Node.andThen((review) =>
                    RecordImplOutcome.call({
                      implementation,
                      verification,
                      review,
                      rounds: round.round + 1,
                    })
                  ),
                )
              ),
            )
          ),
        )
      ),
    )
    return last
      ? reviewed.pipe(Node.andThen((outcome) => Flow.done(outcome)))
      : reviewed.pipe(
        Node.branch({
          if: (outcome) => outcome.review.approved && outcome.review.complete,
          then: (outcome) => Flow.done(outcome),
          else: (outcome) =>
            nextImplRound({
              targetPlan: round.targetPlan,
              plan: round.plan,
              feedback: outcome.review.requiredChanges,
              round: round.round + 1,
              maxRounds: round.maxRounds,
            }),
        }),
      )
  },
})

implRound = ImplementationRound

// ── The final report review loop ────────────────────────────────────────

export const ReportRoundPayload = Schema.Struct({
  draft: Opaque,
  feedback: Schema.Array(Schema.String),
  round: Schema.Number,
  maxRounds: Schema.Number,
})

type ReportRoundInput = Action.PlannedPayload<typeof ReportRoundPayload.Type>
type ReportHandoff = {
  readonly to: (payload: ReportRoundInput) => Node.Node<Flow.To<typeof ReportRoundPayload.Type>>
}
let reportRound: ReportHandoff | undefined
const nextReportRound = (payload: ReportRoundInput) => {
  if (reportRound === undefined) throw new Error("report round is not registered")
  return reportRound.to(payload)
}

/** The legacy `<Loop id="final-report-review-loop" maxIterations={2}>`. */
export const ReportReviewRound = Flow.make("ralf/lighthouse/report-review-round", {
  payload: ReportRoundPayload,
  success: FinalReport,
  error: AgentAction.AgentFailure,
  body: (round) => {
    const last = round.round + 1 >= round.maxRounds
    const written = WriteReport.call({ draft: round.draft })
    return last
      ? written.pipe(Node.andThen((report) => Flow.done(report)))
      : written.pipe(
        Node.andThen((report) =>
          ReviewReport.call({ context: { report, feedback: round.feedback } }).pipe(
            Node.branch({
              if: (review) => review.approved,
              then: () => Flow.done(report),
              else: (review) =>
                nextReportRound({
                  draft: round.draft,
                  feedback: review.requiredChanges,
                  round: round.round + 1,
                  maxRounds: round.maxRounds,
                }),
            }),
          )
        ),
      )
  },
})

reportRound = ReportReviewRound

// ── The workflow ────────────────────────────────────────────────────────

export const LighthouseResult = Schema.Struct({
  plan: PlanOutcome,
  implementation: ImplOutcome,
  comparison: LighthouseComparison,
  report: FinalReport,
})

export const RecordResult = Action.make("ralf/lighthouse/result", {
  payload: LighthouseResult,
  success: LighthouseResult,
})

export const LighthouseCheck = Flow.make("ralf/lighthouse-check", {
  payload: LighthouseInput,
  success: LighthouseResult,
  error: Schema.Union([
    AgentAction.AgentFailure,
    Sleep.SleepRequestInvalid,
    WaitFor.WaitForRequestInvalid,
  ]),
  body: (input) =>
    PlanTargets.call({ input }).pipe(
      Node.andThen((draft) =>
        // The readiness poller, then the human gate only if it never came up.
        LocalReadiness.child({ baseUrl: localBaseUrl(draft), attempt: 1 }).pipe(
          Node.branch({
            if: (readiness) => readiness.ready,
            then: () => FinalizePlan.call({ input, runtime: null }),
            else: () =>
              WaitFor.action.call({ name: RUNTIME_GATE }).pipe(
                Node.andThen((runtime) => FinalizePlan.call({ input, runtime })),
              ),
          }),
          Node.andThen((targetPlan) =>
            // `<MergeQueue maxConcurrency={1}>`: the two baseline runs in order.
            RunLighthouse.call({ plan: targetPlan, target: "local", phase: "baseline" }).pipe(
              Node.andThen((localRun) =>
                RunLighthouse.call({ plan: targetPlan, target: "prod", phase: "baseline" }).pipe(
                  Node.andThen((prodRun) =>
                    Node.all({
                      local: Summarize.call({ target: "local", phase: "baseline", runs: [localRun] }),
                      prod: Summarize.call({ target: "prod", phase: "baseline", runs: [prodRun] }),
                    }).pipe(
                      Node.andThen((baseline) =>
                        ReviewCodebase.call({
                          context: {
                            plan: targetPlan,
                            summary: baseline.local,
                            prodSummary: baseline.prod,
                          },
                        }).pipe(
                          Node.andThen((codebaseReview) =>
                            PlanReviewRound.child({
                              targetPlan,
                              codebaseReview,
                              summary: baseline.local,
                              prodSummary: baseline.prod,
                              feedback: [],
                              slot: 0,
                              maxSlots: MAX_PLAN_REVIEWS,
                            }).pipe(
                              Node.andThen((planOutcome) =>
                                ImplementationRound.child({
                                  targetPlan,
                                  plan: planOutcome.plan,
                                  feedback: [],
                                  round: 0,
                                  maxRounds: MAX_IMPLEMENTATION_ROUNDS,
                                }).pipe(
                                  Node.andThen((implOutcome) =>
                                    RunLighthouse.call({
                                      plan: targetPlan,
                                      target: "local",
                                      phase: "after",
                                    }).pipe(
                                      Node.andThen((afterRun) =>
                                        Summarize.call({
                                          target: "local",
                                          phase: "after",
                                          runs: [afterRun],
                                        }).pipe(
                                          Node.andThen((afterSummary) =>
                                            Compare.call({
                                              before: baseline.local,
                                              after: afterSummary,
                                            }).pipe(
                                              Node.andThen((comparison) =>
                                                ReportReviewRound.child({
                                                  draft: {
                                                    targetPlan,
                                                    planOutcome,
                                                    implOutcome,
                                                    comparison,
                                                    baseline: baseline.local,
                                                    after: afterSummary,
                                                  },
                                                  feedback: [],
                                                  round: 0,
                                                  maxRounds: MAX_REPORT_REVIEWS,
                                                }).pipe(
                                                  Node.andThen((report) =>
                                                    RecordResult.call({
                                                      plan: planOutcome,
                                                      implementation: implOutcome,
                                                      comparison,
                                                      report,
                                                    })
                                                  ),
                                                )
                                              ),
                                            )
                                          ),
                                        )
                                      ),
                                    )
                                  ),
                                )
                              ),
                            )
                          ),
                        )
                      ),
                    )
                  ),
                )
              ),
            )
          ),
        )
      ),
    ),
})

export const lighthouseRegistration = Layer.mergeAll(
  Interpreter.layer(LighthouseCheck),
  Interpreter.layer(LocalReadiness),
  Interpreter.layer(PlanReviewRound),
  Interpreter.layer(ImplementationRound),
  Interpreter.layer(ReportReviewRound),
  computeLayers,
  RecordReadiness.toLayer((payload) => Effect.succeed(payload)),
  RecordPlanOutcome.toLayer((payload) => Effect.succeed(payload)),
  RecordImplOutcome.toLayer((payload) => Effect.succeed(payload)),
  RecordResult.toLayer((payload) => Effect.succeed(payload)),
  Sleep.layer,
  WaitFor.layer,
)

export default LighthouseCheck
