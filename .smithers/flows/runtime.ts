/**
 * The host `smithers workflow run` used to supply.
 *
 * The pack's workflows were executed by the Smithers CLI, which owned the
 * engine and the database. A flow is a value, so this module builds the
 * composition: every flow's registration, its action implementations, an
 * engine, and the agent host. The seat resolver stays out — it is the
 * credentialed half, and the program with provider keys provides it.
 */
import { NodeCrypto, NodeFileSystem } from "@effect/platform-node"
import * as Agent from "@smthrs/agent/Agent"
import * as AgentAction from "@smthrs/agent/AgentAction"
import { FlowEngine } from "@smthrs/engine"
import { StepBoundary, WorkspaceSandbox } from "@smthrs/engine-store"
import { Action } from "@smthrs/flow"
import * as NodeRuntime from "@smthrs/flows/NodeRuntime"
import { Jj } from "@smthrs/kernel"
import * as Registry from "@smthrs/registry/Registry"
import { Effect, Layer, Option } from "effect"

import { bugRegressionAuditRegistration } from "./bug-regression-audit.ts"
import { bugRegressionAuditPrRegistration } from "./bug-regression-audit-pr.ts"
import { cyberSecurityAuditRegistration } from "./cyber-security-audit.ts"
import { helloWorldRegistration } from "./hello-world.ts"
import { imageGenerationRegistration } from "./image-generation.ts"
import { lighthouseRegistration } from "./lighthouse-check.ts"

/** The engine's compensable-snapshot port; these workflows take no snapshots. */
export const stubJj = Layer.succeed(
  Jj.Jj,
  Jj.make({
    snapshot: () => Effect.succeed({ changeId: "ralf-snapshot" as never }),
    restore: () => Effect.void,
    diff: () => Effect.succeed(""),
    workspaceAdd: () => Effect.void,
    workspaceForget: () => Effect.void,
    status: () => Effect.succeed(""),
  }),
)

/** One registry and one sandbox budget, shared by every model-backed step. */
export const agentHost = AgentAction.layerHost({
  registry: Registry.makeNoop({
    list: () => Effect.succeed([]),
    visible: () => Effect.succeed([]),
    getOption: () => Effect.succeed(Option.none()),
  }),
  limits: { calls: 128 },
  capabilityEnvelope: [],
  maxFrames: 32,
})

/** Every flow this pack publishes. */
export const registrations = Layer.mergeAll(
  helloWorldRegistration,
  imageGenerationRegistration,
  bugRegressionAuditRegistration,
  bugRegressionAuditPrRegistration,
  lighthouseRegistration,
  cyberSecurityAuditRegistration,
)

const shared = registrations.pipe(
  Layer.provideMerge(Layer.merge(agentHost, Agent.layer)),
  Layer.provideMerge(Agent.layerDefaults),
  Layer.provideMerge(Action.layerImplementations),
)

/** In-process state: right for a plan check, no help in a crash. */
export const memoryHost = shared.pipe(
  Layer.provideMerge(FlowEngine.layerMemory),
  Layer.provideMerge(NodeCrypto.layer),
)

/**
 * Durable state over one SQLite file. `isAlive` answering `false` means "the
 * recorded owner is gone, take the run", which is what lets a killed audit
 * resume and would be unsafe for a multi-process host.
 */
export const durableHost = (filename: string) =>
  shared.pipe(
    Layer.provideMerge(
      NodeRuntime.layer(
        { filename, owner: { hostId: "ralf-workflows" }, isAlive: () => Effect.succeed(false) },
        StepBoundary.layer,
        WorkspaceSandbox.layerFileSystem(),
        Layer.empty,
      ),
    ),
    Layer.provideMerge(stubJj),
    Layer.provideMerge(NodeCrypto.layer),
    Layer.provideMerge(NodeFileSystem.layer),
  )
