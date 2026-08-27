/**
 * bug-regression-audit, ported from a legacy `smithers-orchestrator` TSX
 * workflow to Smithers Flows.
 *
 * diff intake → checks → change map → rules recall → risk classification →
 * (route reviews) → context gather/synthesise → hunters → (deep panel) →
 * synthesis → validation → report.
 *
 * The legacy file leaned on five composite components — `<CheckSuite>`,
 * `<ClassifyAndRoute>`, `<GatherAndSynthesize>`, `<Panel>`, `<Debate>` — and
 * re-derived which of them to mount from `ctx.outputMaybe` on every render
 * tick. Flows has none of those nodes and needs none: each is a fan-out and a
 * join, which is `Node.all` followed by a step that reads the members. What the
 * composites bought — and what this port keeps — is that the shape is decided
 * once, from the classifier's own answer, in `flows/audit-selection.ts`.
 */
import * as AgentAction from "@smthrs/agent/AgentAction"
import { Action, Flow, Interpreter } from "@smthrs/flow"
import { Node } from "@smthrs/plan"
import { Effect, Layer, Schema } from "effect"

import {
  buildAuditReport,
  buildDiffIntake,
  changeMapPrompt,
  contextPrompt,
  contextSynthesisPrompt,
  deepPanelPrompt,
  fallbackValidation,
  feedbackMemoryPrompt,
  findingSynthesisPrompt,
  hunterDefinitions,
  hunterPrompt,
  quickValidationPrompt,
  riskClassificationPrompt,
  routePrompt,
  rulesRecallPrompt,
  runValidationChecks,
  validatorTopic,
} from "../components/bug-regression-audit"
import {
  AuditInput,
  AuditReport,
  CandidateBatch,
  CategoryReview,
  ChangeMap,
  CheckEvidence,
  ContextBundle,
  ContextGather,
  DiffIntake,
  FeedbackMemoryUpdate,
  RiskClassification,
  RulesRecall,
  SynthesizedFindings,
  ValidationArgument,
  ValidationReport,
} from "./audit-schemas.ts"
import {
  activeContextSources,
  activeHunters,
  checkCommands,
  needsDeepPanel,
  needsRouteReviews,
  type AuditMode,
} from "./audit-selection.ts"
import { seats } from "./seats.ts"

type Input = typeof AuditInput.Type

/** The deterministic intake: it reads a working tree, so it is non-deterministic. */
export const Intake = Action.make("ralf/bug-audit/diff-intake", {
  payload: { input: AuditInput },
  success: DiffIntake,
  nondeterministic: true,
})

export const RunChecks = Action.make("ralf/bug-audit/check-evidence", {
  payload: { input: AuditInput, intake: DiffIntake, commands: Schema.Array(Schema.String) },
  success: CheckEvidence,
  nondeterministic: true,
})

const agentStep = <Output extends Schema.Top>(
  name: string,
  output: Output,
  prompt: (payload: { input: Input; intake: unknown; context: unknown }) => string,
  teaching: string,
) =>
  AgentAction.make(`ralf/bug-audit/${name}`, {
    payload: { input: AuditInput, intake: DiffIntake, context: Schema.Unknown },
    output,
    seat: seats.smartTool,
    system: [teaching],
    prompt: (payload) => prompt(payload as never),
  })

export const BuildChangeMap = agentStep(
  "change-map",
  ChangeMap,
  ({ input, intake }) => changeMapPrompt(input as never, intake as never),
  "You map a diff onto the behaviour it can change. Cite files and symbols.",
)

export const RecallRules = agentStep(
  "rules-recall",
  RulesRecall,
  ({ input, intake }) => rulesRecallPrompt(input as never, intake as never),
  "You recall the project's own rules and the patterns past audits accepted or dismissed.",
)

export const Classify = agentStep(
  "risk-classification",
  RiskClassification,
  ({ context, input, intake }) => {
    const { changeMap, rules } = context as { changeMap: unknown; rules: unknown }
    return riskClassificationPrompt(input as never, intake as never, changeMap, rules)
  },
  "You classify each changed item by risk category and level.",
)

export const ReviewCategory = agentStep(
  "category-review",
  CategoryReview,
  ({ context, input, intake }) => {
    const { changeMap, item, rules } = context as {
      item: unknown
      changeMap: unknown
      rules: unknown
    }
    return routePrompt(item, input as never, intake as never, changeMap, rules)
  },
  "You review one classified item in its own category and say what a hunter should look for.",
)

export const GatherContext = agentStep(
  "context-gather",
  ContextGather,
  ({ context, input, intake }) => {
    const { changeMap, routeReviews, rules, sourceName } = context as {
      sourceName: string
      changeMap: unknown
      rules: unknown
      routeReviews: unknown[]
    }
    return contextPrompt(
      sourceName as never,
      input as never,
      intake as never,
      changeMap,
      rules,
      routeReviews as never,
    )
  },
  "You gather one kind of context for the diff and cite exactly what you read.",
)

export const SynthesizeContext = agentStep(
  "context-synthesis",
  ContextBundle,
  ({ context }) => contextSynthesisPrompt((context as { gathered: Record<string, unknown> }).gathered),
  "You merge the gathered context into one bundle and keep every citation.",
)

export const Hunt = agentStep(
  "hunter",
  CandidateBatch,
  ({ context, input, intake }) => {
    const { bundle, changeMap, checks, hunter, routeReviews, rules } = context as {
      hunter: unknown
      changeMap: unknown
      rules: unknown
      bundle: unknown
      routeReviews: unknown[]
      checks: unknown
    }
    return hunterPrompt(
      hunter as never,
      input as never,
      intake as never,
      changeMap,
      rules,
      bundle,
      routeReviews as never,
      checks as never,
    )
  },
  "You hunt for one category of regression bug and produce evidence-backed candidates.",
)

export const DeepPanel = agentStep(
  "deep-panel",
  CandidateBatch,
  ({ context, input, intake }) => {
    const { batches, bundle } = context as { batches: unknown[]; bundle: unknown }
    return deepPanelPrompt(input as never, intake as never, { candidateBatches: batches }, bundle)
  },
  "You moderate a panel of reviewers over the hunters' candidates and synthesise one batch.",
)

export const Synthesize = agentStep(
  "finding-synthesis",
  SynthesizedFindings,
  ({ context, input }) => {
    const { batches, checks, panel } = context as {
      batches: unknown[]
      panel: unknown
      checks: unknown
    }
    return findingSynthesisPrompt(input as never, batches as never, panel as never, checks as never)
  },
  "You merge candidate batches into one set of findings and discard what the evidence does not support.",
)

export const JudgeQuick = agentStep(
  "validator-quick",
  ValidationReport,
  ({ context, input, intake }) => {
    const { checks, synthesized } = context as { synthesized: unknown; checks: unknown }
    return quickValidationPrompt(input as never, intake as never, synthesized as never, checks as never)
  },
  "You are a skeptic. Keep only findings the evidence supports.",
)

/**
 * The legacy `<Debate proposer opponent judge rounds>`.
 *
 * A debate is a fan-out of positions and a judge over them, so it is
 * `Node.all` of two argument steps and one verdict step. `rounds` is gone: the
 * legacy component looped internally, and a second round would be a trampoline
 * here — which the pack never used, so the port does not invent one.
 */
export const Argue = agentStep(
  "validator-argument",
  ValidationArgument,
  ({ context, input, intake }) => {
    const { checks, position, synthesized } = context as {
      position: "for" | "against"
      synthesized: unknown
      checks: unknown
    }
    return `${validatorTopic(input as never, intake as never, synthesized as never, checks as never)}

Argue the "${position}" position.`
  },
  "You argue one side of whether the candidate findings are real, from the evidence only.",
)

export const JudgeDebate = agentStep(
  "validator-verdict",
  ValidationReport,
  ({ context, input, intake }) => {
    const { arguments: args, checks, synthesized } = context as {
      synthesized: unknown
      checks: unknown
      arguments: unknown[]
    }
    return `${validatorTopic(input as never, intake as never, synthesized as never, checks as never)}

Arguments:
${JSON.stringify(args, null, 2)}`
  },
  "You judge the debate and return the findings the evidence sustains.",
)

export const Remember = agentStep(
  "feedback-memory",
  FeedbackMemoryUpdate,
  ({ context, input }) => feedbackMemoryPrompt(input as never, (context as { report: unknown }).report),
  "You record the rules this audit's feedback teaches, for the next one.",
)

/** The fallback verdict for a diff with nothing to audit. */
export const Fallback = Action.make("ralf/bug-audit/validator-fallback", {
  payload: { reason: Schema.String, verdict: ValidationReport.fields.verdict },
  success: ValidationReport,
})

export const fallbackLayer = Fallback.toLayer(({ reason, verdict }) =>
  Effect.succeed({ ...fallbackValidation(reason), verdict } as never)
)

export const WriteReport = Action.make("ralf/bug-audit/report", {
  payload: {
    input: AuditInput,
    intake: DiffIntake,
    validation: ValidationReport,
    checks: CheckEvidence,
  },
  success: AuditReport,
  nondeterministic: true,
})

export const computeLayers = Layer.mergeAll(
  Intake.toLayer(({ input }) => Effect.promise(() => buildDiffIntake(input as never) as never)),
  RunChecks.toLayer(({ commands, input, intake }) =>
    Effect.promise(() =>
      runValidationChecks({ ...(input as object), checkCommands: [...commands] } as never, intake as never) as never
    )
  ),
  WriteReport.toLayer(({ checks, input, intake, validation }) =>
    Effect.promise(() =>
      buildAuditReport(input as never, intake as never, validation as never, checks as never) as never
    )
  ),
  fallbackLayer,
)

/**
 * The hunt, synthesis, and validation phase.
 *
 * How many hunters run depends on what the classifier answered, and a body
 * plans from *its own payload* — a planned handle cannot be computed with. So
 * the phase is a child flow: the classification arrives as a concrete value
 * here, `activeHunters` picks the set, and this plan's width is this run's.
 * That is the same boundary the legacy `<Parallel id="bug-hunters">` drew once
 * the render loop had an answer to read.
 */
export const HuntPayload = Schema.Struct({
  input: AuditInput,
  intake: DiffIntake,
  mode: Schema.Literals(["quick", "standard", "deep"]),
  changeMap: ChangeMap,
  rules: RulesRecall,
  classification: RiskClassification,
  bundle: ContextBundle,
  checks: CheckEvidence,
})

export const HuntPhase = Flow.make("ralf/bug-regression-audit/hunt", {
  payload: HuntPayload,
  success: AuditReport,
  error: AgentAction.AgentFailure,
  body: (phase) => {
    const { bundle, changeMap, checks, input, intake, mode, rules } = phase
    const hunters = activeHunters(mode, phase.classification as never)
    return Node.all(
      Object.fromEntries(
        hunters.map((hunter) => [
          hunter.id,
          Hunt.call({
            input,
            intake,
            context: { hunter, changeMap, rules, bundle, routeReviews: [], checks },
          }),
        ]),
      ) as Record<string, Node.Node<typeof CandidateBatch.Type, AgentAction.AgentFailure>>,
    ).pipe(
      Node.andThen((batches) => {
        const list = hunters.map((hunter) => batches[hunter.id] as never)
        // `<Panel>` in deep mode: a moderator over the hunters' batches.
        return needsDeepPanel(mode)
          ? DeepPanel.call({ input, intake, context: { batches: list, bundle } }).pipe(
            Node.andThen((panel) =>
              Synthesize.call({ input, intake, context: { batches: list, panel, checks } })
            ),
          )
          : Synthesize.call({ input, intake, context: { batches: list, panel: null, checks } })
      }),
      Node.andThen((findings) => {
        // `<Debate>` for the thorough modes, one skeptic pass for quick.
        const validated = mode === "quick"
          ? JudgeQuick.call({ input, intake, context: { synthesized: findings, checks } })
          : Node.all({
            for: Argue.call({
              input,
              intake,
              context: { position: "for", synthesized: findings, checks },
            }),
            against: Argue.call({
              input,
              intake,
              context: { position: "against", synthesized: findings, checks },
            }),
          }).pipe(
            Node.andThen((args) =>
              JudgeDebate.call({
                input,
                intake,
                context: {
                  synthesized: findings,
                  checks,
                  arguments: [args.for, args.against],
                },
              })
            ),
          )
        return validated.pipe(
          Node.andThen((validation) => WriteReport.call({ input, intake, validation, checks })),
        )
      }),
    )
  },
})

export const BugRegressionAudit = Flow.make("ralf/bug-regression-audit", {
  payload: AuditInput,
  success: AuditReport,
  error: AgentAction.AgentFailure,
  body: (input) => {
    const mode = (input.auditMode ?? "standard") as AuditMode
    const sources = activeContextSources(mode)
    const commands = checkCommands(input.checkCommands ?? [])
    return Intake.call({ input }).pipe(
      Node.andThen((intake) =>
        RunChecks.call({ input, intake, commands }).pipe(
          Node.andThen((checks) =>
            // The change map and the rules recall are independent reads of the
            // same diff, which is what the legacy sequence spent two ticks on.
            Node.all({
              changeMap: BuildChangeMap.call({ input, intake, context: null }),
              rules: RecallRules.call({ input, intake, context: null }),
            }).pipe(
              Node.andThen((mapped) =>
                Classify.call({
                  input,
                  intake,
                  context: { changeMap: mapped.changeMap, rules: mapped.rules },
                }).pipe(
                  Node.andThen((classification) =>
                    // `<GatherAndSynthesize>`: fan out over the sources this
                    // mode gathers, then merge them.
                    Node.all(
                      Object.fromEntries(
                        sources.map((sourceName) => [
                          sourceName,
                          GatherContext.call({
                            input,
                            intake,
                            context: {
                              sourceName,
                              changeMap: mapped.changeMap,
                              rules: mapped.rules,
                              routeReviews: [],
                            },
                          }),
                        ]),
                      ) as Record<string, Node.Node<typeof ContextGather.Type, AgentAction.AgentFailure>>,
                    ).pipe(
                      Node.andThen((gathered) =>
                        SynthesizeContext.call({ input, intake, context: { gathered } }).pipe(
                          Node.andThen((bundle) =>
                            HuntPhase.child({
                              input,
                              intake,
                              mode,
                              changeMap: mapped.changeMap,
                              rules: mapped.rules,
                              classification,
                              bundle,
                              checks,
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
  },
})

export const bugRegressionAuditRegistration = Layer.mergeAll(
  Interpreter.layer(BugRegressionAudit),
  Interpreter.layer(HuntPhase),
  computeLayers,
)

export { needsRouteReviews }

export default BugRegressionAudit
