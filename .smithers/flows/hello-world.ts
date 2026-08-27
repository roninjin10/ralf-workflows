/**
 * hello-world, ported from a legacy `smithers-orchestrator` TSX workflow.
 *
 * The smallest thing this pack ships: one deterministic step returning a fixed
 * message. `createSmithers` + `<Workflow><Task/></Workflow>` becomes a flow
 * whose body names one action — and the action's implementation is attached
 * separately, which is the whole authoring model in miniature.
 */
import { Action, Flow, Interpreter } from "@smthrs/flow"
import { Effect, Layer, Schema } from "effect"

export const Greeting = Schema.Struct({ message: Schema.Literal("Hello World") })

export const Greet = Action.make("ralf/hello-world/greet", {
  payload: Schema.Struct({}),
  success: Greeting,
})

export const greetLayer = Greet.toLayer(() => Effect.succeed({ message: "Hello World" as const }))

export const HelloWorld = Flow.make("ralf/hello-world", {
  payload: Schema.Struct({}),
  success: Greeting,
  body: () => Greet.call({}),
})

export const helloWorldRegistration = Layer.merge(Interpreter.layer(HelloWorld), greetLayer)

export default HelloWorld
