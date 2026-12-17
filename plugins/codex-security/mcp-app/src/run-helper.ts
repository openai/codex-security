import { spawn } from "node:child_process";
export function runHelperWithInput(
  executable: string,
  args: string[],
  input: string | Buffer,
  label: string,
  signal?: AbortSignal,
  env?: NodeJS.ProcessEnv,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, {
      env,
      signal,
      killSignal: "SIGKILL",
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    const output: string[] = [],
      errors: string[] = [];
    child.stdout
      .setEncoding("utf8")
      .on("data", (chunk: string) => output.push(chunk));
    child.stderr
      .setEncoding("utf8")
      .on("data", (chunk: string) => errors.push(chunk));
    let inputError: Error | undefined;
    child.on("error", (error) => {
      if (signal?.aborted) {
        // A killed helper can remain in a kernel filesystem call until its mount responds.
        child.stdin.destroy();
        child.stdout.destroy();
        child.stderr.destroy();
        child.unref();
      }
      reject(error);
    });
    child.stdin.on("error", (error: Error) => {
      inputError = error;
    });
    child.on("close", (code, signal) => {
      const detail = errors.join("").trim();
      if (code !== 0 && detail) reject(new Error(detail));
      else if (inputError) reject(inputError);
      else if (code === 0) resolve(output.join(""));
      else reject(new Error(`${label} exited with ${signal ?? code}.`));
    });
    child.stdin.end(input);
  });
}
