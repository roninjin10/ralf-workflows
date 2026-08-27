/**
 * Codex image generation, extracted from the legacy workflow file.
 *
 * All of this lived below the `<Workflow>` in `smithers-image-generation.tsx`
 * and never needed the renderer. It moves here so the flow declaration is about
 * topology and this is about spawning `codex exec` and finding what it wrote.
 * The behaviour — the prompt, the flags, the five-minute timeout, the 25 kB
 * minimum, the newest-file-after-start rule — is unchanged.
 */
import { spawn } from "node:child_process"
import { copyFileSync, existsSync, mkdirSync, readdirSync, statSync } from "node:fs"
import { basename, extname, join, resolve } from "node:path"

export interface ImageResult {
  readonly prompt: string
  readonly outputDir: string
  readonly imagePath: string
  readonly provider: string
  readonly model: string
  readonly generationNotes: string
}

export async function generateImage(input: {
  prompt: string;
  style: string;
  outputDir: string;
  outputPath: string;
}): Promise<ImageResult> {
  const startedAt = Date.now();
  const imagePath = resolve(input.outputPath);
  const outputDir = resolve(input.outputDir);
  mkdirSync(outputDir, { recursive: true });

  await runCodexImageGeneration(input.prompt, input.style, startedAt);

  const generatedImage = findNewestGeneratedImageAfter(startedAt);
  if (!generatedImage) {
    throw new Error("Codex finished, but no fresh generated image was found in $CODEX_HOME/generated_images.");
  }

  copyFileSync(generatedImage, imagePath);
  const size = statSync(imagePath).size;
  if (size < 25_000) {
    throw new Error(`Generated image is suspiciously small: ${imagePath} (${size} bytes).`);
  }

  return {
    prompt: `${input.prompt}\n\nStyle: ${input.style}`,
    outputDir,
    imagePath,
    provider: "codex-built-in-image-generation",
    model: "codex-built-in",
    generationNotes: `Ran codex exec with image_generation and imagegenext enabled, then copied ${generatedImage}. Output size: ${size} bytes.`,
  };
}

async function runCodexImageGeneration(prompt: string, style: string, startedAt: number): Promise<void> {
  const fullPrompt = `Use the built-in image generation tool to generate exactly one new PNG.

Prompt:
${prompt}

Style:
${style}

Requirements:
- Use Codex built-in image generation only.
- Do not use external image providers, screenshots, SVG, HTML, canvas, or placeholder art.
- Create a fresh image after ${new Date(startedAt).toISOString()}.`;

  await run("codex", [
    "exec",
    "--json",
    "--enable",
    "image_generation",
    "--enable",
    "imagegenext",
    "-c",
    "suppress_unstable_features_warning=true",
    "--sandbox",
    "read-only",
    "--skip-git-repo-check",
    "-C",
    process.cwd(),
    fullPrompt,
  ]);
}

function run(command: string, args: string[]): Promise<void> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, { stdio: ["ignore", "ignore", "pipe"] });
    const stderr: Buffer[] = [];
    const timeout = setTimeout(() => {
      child.kill("SIGTERM");
      reject(new Error(`${command} timed out.`));
    }, 1000 * 60 * 5);

    child.stderr.on("data", (chunk: Buffer | string) => stderr.push(Buffer.from(chunk)));
    child.on("error", (error: Error) => {
      clearTimeout(timeout);
      reject(error);
    });
    child.on("close", (code: number | null) => {
      clearTimeout(timeout);
      if (code === 0) {
        resolvePromise();
        return;
      }
      reject(new Error(`${command} exited with code ${code}.\n${Buffer.concat(stderr).toString("utf8")}`));
    });
  });
}

function findNewestGeneratedImageAfter(startedAt: number): string | null {
  const images = listGeneratedImages()
    .map((path) => ({ path, stat: statSync(path) }))
    .filter(({ stat }) => stat.mtimeMs >= startedAt && stat.size >= 25_000)
    .sort((a, b) => b.stat.mtimeMs - a.stat.mtimeMs);
  return images[0]?.path ?? null;
}

function listGeneratedImages(): string[] {
  const root = resolve(process.env.CODEX_HOME ?? join(process.env.HOME ?? ".", ".codex"), "generated_images");
  if (!existsSync(root)) return [];

  const images: string[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      if (entry.isFile() && /\.(png|jpg|jpeg|webp)$/i.test(entry.name)) images.push(path);
    }
  };
  walk(root);
  return images;
}

export function resolveOutputPath(outputPath: string | null | undefined, outputDir: string, fileName: string): string {
  if (outputPath && outputPath.trim()) {
    return resolve(outputPath);
  }
  const safeFileName = fileName.endsWith(".png") ? basename(fileName, extname(fileName)) : fileName;
  return resolve(join(outputDir, `${safeFileName}.png`));
}
