// Entry point. In production the environment is checked BEFORE anything else loads, so a misconfigured
// instance refuses to start with a clear message instead of running insecurely (or failing with a stack trace).
let config, productionProblems, productionWarnings;
try {
  ({ config, productionProblems, productionWarnings } = await import("./src/config.js"));
} catch (e) {
  console.error(`\n${e.message}\n`);
  process.exit(1);
}

if (config.isProd) {
  const problems = productionProblems();
  if (problems.length) {
    console.error("\nRefusing to start in production. Fix these first:\n" + problems.map((p) => `  - ${p}`).join("\n") + "\n");
    process.exit(1);
  }
  for (const w of productionWarnings()) console.warn(`[warning] ${w}`);
}

try {
  const { start } = await import("./src/app.js");
  start();
} catch (e) {
  console.error("\nStartup failed:", e.message ?? e, "\n");
  process.exit(1);
}
