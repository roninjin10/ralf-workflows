/**
 * smithers-image-generation, ported from a legacy TSX workflow.
 *
 * One step that shells out to Codex's built-in image generation and copies the
 * result where the caller asked. The legacy `<Task>` took an async child
 * closing over `ctx.input`; here the work is an Action whose implementation is
 * attached separately, and the `timeoutMs={6 * 60_000}` on the task is gone —
 * the spawn keeps its own five-minute kill, and step liveness is the engine's
 * retry deadline and ownership fence.
 */
import { Action, Flow, Interpreter } from "@smthrs/flow"
import { Effect, Layer, Schema } from "effect"

import { generateImage, resolveOutputPath } from "../lib/image.ts"

export const ImageResult = Schema.Struct({
  prompt: Schema.String,
  outputDir: Schema.String,
  imagePath: Schema.String,
  provider: Schema.String,
  model: Schema.String,
  generationNotes: Schema.String,
})

/** The legacy `inputSchema` defaults, unchanged. */
export const DEFAULTS = {
  prompt: "A clean startup pitch title slide for a construction technology company.",
  style: "minimal, clean, industrial SaaS, large confident typography",
  outputDir: ".smithers/image-generations/latest",
  fileName: "generated-image",
} as const

export const ImagePayload = Schema.Struct({
  prompt: Schema.optional(Schema.String),
  style: Schema.optional(Schema.String),
  outputDir: Schema.optional(Schema.String),
  fileName: Schema.optional(Schema.String),
  outputPath: Schema.optional(Schema.NullOr(Schema.String)),
})

/**
 * Non-deterministic: it spawns a model that writes a new file every time, so a
 * replay must not reuse an earlier attempt's result.
 */
export const Generate = Action.make("ralf/image-generation/generate", {
  payload: {
    prompt: Schema.String,
    style: Schema.String,
    outputDir: Schema.String,
    outputPath: Schema.String,
  },
  success: ImageResult,
  nondeterministic: true,
})

export const generateLayer = Generate.toLayer((payload) => Effect.promise(() => generateImage(payload)))

export const ImageGeneration = Flow.make("ralf/image-generation", {
  payload: ImagePayload,
  success: ImageResult,
  body: (payload) => {
    const outputDir = payload.outputDir ?? DEFAULTS.outputDir
    const outputPath = resolveOutputPath(
      payload.outputPath ?? null,
      outputDir,
      payload.fileName ?? DEFAULTS.fileName,
    )
    return Generate.call({
      prompt: payload.prompt ?? DEFAULTS.prompt,
      style: payload.style ?? DEFAULTS.style,
      outputDir,
      outputPath,
    })
  },
})

export const imageGenerationRegistration = Layer.merge(
  Interpreter.layer(ImageGeneration),
  generateLayer,
)

export default ImageGeneration
