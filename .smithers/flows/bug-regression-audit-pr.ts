/**
 * bug-regression-audit-pr, ported from a legacy `smithers-orchestrator` TSX
 * workflow to Smithers Flows.
 *
 * resolve the PR → prepare a merge-base checkout → run the audit against it →
 * map findings onto the PR's changed lines → publish or dry-run → final output.
 *
 * Two shapes change. The legacy body mounted six mutually exclusive `<Task
 * id="final-output">` elements, one per failure point, and decided between them
 * by re-reading every prior output on each render tick; here each refusal is a
 * `Node.branch` arm, so the whole decision tree is in the plan. And
 * `<Subflow mode="childRun">` is `BugRegressionAudit.child(...)`: one node in
 * this plan, its own execution and journal over there — the same boundary, with
 * the output typed instead of matched by table name.
 */
import * as AgentAction from "@smthrs/agent/AgentAction"
import { Action, Flow, Interpreter } from "@smthrs/flow"
import { Node } from "@smthrs/plan"
import { Effect, Layer, Schema } from "effect"

import {
  buildAuditSubflowInput,
  buildCommentPlan,
  buildFailedOutput,
  buildFinalOutput,
  fetchPullRequestFiles,
  preparePullRequestCheckout,
  publishOrPrepare,
  resolvePullRequest,
} from "../components/bug-regression-audit-pr"
import { AuditInput, AuditReport } from "./audit-schemas.ts"
import { BugRegressionAudit } from "./bug-regression-audit.ts"
import {
  Checkout,
  CommentPlan,
  PrAuditInput,
  PrAuditOutput,
  PrResolution,
  PublishResult,
} from "./pr-schemas.ts"

/** Every step here touches GitHub or a working tree, so none may be replayed. */
const io = { nondeterministic: true } as const

export const ResolvePr = Action.make("ralf/pr-audit/resolve-pr", {
  payload: { input: PrAuditInput },
  success: PrResolution,
  ...io,
})

export const PrepareCheckout = Action.make("ralf/pr-audit/prepare-checkout", {
  payload: { input: PrAuditInput, pr: PrResolution.fields.pr },
  success: Checkout,
  ...io,
})

export const MapComments = Action.make("ralf/pr-audit/map-comments", {
  payload: { input: PrAuditInput, pr: PrResolution.fields.pr, audit: AuditReport },
  success: CommentPlan,
  ...io,
})

export const Publish = Action.make("ralf/pr-audit/publish", {
  payload: {
    input: PrAuditInput,
    pr: PrResolution.fields.pr,
    audit: AuditReport,
    plan: CommentPlan,
  },
  success: PublishResult,
  // Outward: it posts a review or a comment on someone's pull request.
  tier: "irreversible",
})

export const FinalOutput = Action.make("ralf/pr-audit/final-output", {
  payload: {
    input: PrAuditInput,
    pr: PrResolution.fields.pr,
    audit: AuditReport,
    plan: CommentPlan,
    publish: PublishResult,
    limitations: Schema.Array(Schema.String),
  },
  success: PrAuditOutput,
})

/** The refusal path: a resolution or checkout that failed still reports. */
export const FailedOutput = Action.make("ralf/pr-audit/failed-output", {
  payload: {
    input: PrAuditInput,
    resolution: PrResolution,
    summary: Schema.String,
    limitations: Schema.Array(Schema.String),
  },
  success: PrAuditOutput,
})

/** Builds the audit's input from the checkout, as the legacy `<Subflow input>` did. */
export const AuditInputFor = Action.make("ralf/pr-audit/audit-input", {
  payload: { input: PrAuditInput, checkout: Checkout, pr: PrResolution.fields.pr },
  success: AuditInput,
})

const message = (error: unknown) => (error instanceof Error ? error.message : String(error))

export const computeLayers = Layer.mergeAll(
  ResolvePr.toLayer(({ input }) => Effect.promise(() => resolvePullRequest(input as never) as never)),
  PrepareCheckout.toLayer(({ input, pr }) =>
    Effect.promise(() => preparePullRequestCheckout(input as never, pr as never) as never)
  ),
  AuditInputFor.toLayer(({ checkout, input, pr }) =>
    Effect.succeed(buildAuditSubflowInput(input as never, checkout as never, pr as never) as never)
  ),
  MapComments.toLayer(({ audit, input, pr }) =>
    Effect.promise(async () => {
      // The legacy task caught a fetch failure and reported it as a limitation
      // rather than failing the run; that behaviour is unchanged.
      try {
        const files = await fetchPullRequestFiles(pr as never)
        return buildCommentPlan(input as never, pr as never, audit as never, files) as never
      } catch (error) {
        return {
          ...(buildCommentPlan(input as never, pr as never, audit as never, []) as object),
          limitations: [`Could not fetch or parse PR changed files: ${message(error)}`],
        } as never
      }
    })
  ),
  Publish.toLayer(({ audit, input, plan, pr }) =>
    Effect.promise(async () => {
      try {
        return (await publishOrPrepare(input as never, pr as never, audit as never, plan as never)) as never
      } catch (error) {
        return {
          mode: (input as { publishMode?: string }).publishMode ?? "dry-run",
          failed: true,
          published: null,
          limitations: [`Could not publish PR comments: ${message(error)}`],
        } as never
      }
    })
  ),
  FinalOutput.toLayer(({ audit, input, limitations, plan, pr, publish }) =>
    Effect.succeed(
      buildFinalOutput(
        input as never,
        pr as never,
        audit as never,
        plan as never,
        publish as never,
        [...limitations],
      ) as never,
    )
  ),
  FailedOutput.toLayer(({ input, limitations, resolution, summary }) =>
    Effect.succeed(
      buildFailedOutput(input as never, resolution as never, summary, [...limitations]) as never,
    )
  ),
)

export const BugRegressionAuditPr = Flow.make("ralf/bug-regression-audit-pr", {
  payload: PrAuditInput,
  success: PrAuditOutput,
  // The child audit's seats can fail; that failure is this flow's too.
  error: AgentAction.AgentFailure,
  body: (input) =>
    ResolvePr.call({ input }).pipe(
      Node.branch({
        if: (resolution) => resolution.status === "resolved",
        then: (resolution) =>
          PrepareCheckout.call({ input, pr: resolution.pr }).pipe(
            Node.branch({
              if: (checkout) => checkout.status === "ready",
              then: (checkout) =>
                AuditInputFor.call({ input, checkout, pr: resolution.pr }).pipe(
                  Node.andThen((auditInput) =>
                    // `<Subflow mode="childRun">`: one node here, its own
                    // execution and journal there.
                    BugRegressionAudit.child(auditInput).pipe(
                      Node.andThen((audit) =>
                        MapComments.call({ input, pr: resolution.pr, audit }).pipe(
                          Node.andThen((plan) =>
                            Publish.call({ input, pr: resolution.pr, audit, plan }).pipe(
                              Node.andThen((publish) =>
                                FinalOutput.call({
                                  input,
                                  pr: resolution.pr,
                                  audit,
                                  plan,
                                  publish,
                                  limitations: checkout.limitations,
                                })
                              ),
                            )
                          ),
                        )
                      ),
                    )
                  ),
                ),
              else: (checkout) =>
                FailedOutput.call({
                  input,
                  resolution,
                  summary: checkout.summary,
                  limitations: checkout.limitations,
                }),
            }),
          ),
        else: (resolution) =>
          FailedOutput.call({
            input,
            resolution,
            summary: resolution.summary,
            limitations: resolution.limitations,
          }),
      }),
    ),
})

export const bugRegressionAuditPrRegistration = Layer.merge(
  Interpreter.layer(BugRegressionAuditPr),
  computeLayers,
)

export default BugRegressionAuditPr
