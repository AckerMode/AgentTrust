// Mounts AgentTrust's Open Agentic Web browser runtime in standalone or embedded pages.
export class AgentTrustRuntimeMount {
  static GREETING = "I am the AgentTrust Open Agentic Web Assistant. I can look up security rules (like AT-PEER-002), explain deterministic findings, summarize demo reports, or analyze supplied manifest and network JSON locally.";

  static async start(targetSelector = "#agent-app", originUrl = null) {
    const status = document.querySelector("#assistant-status");
    const siteBase = originUrl || new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot(targetSelector, {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      const needsKey = !booted.engine.mockLLM && !booted.engine.publisherFundedLLM && (!booted.engine.byokKey || booted.engine.byokKey === "demo");
      if (status) {
        status.textContent = needsKey
          ? "Assistant ready — add an OpenAI-compatible key or local endpoint in AI model settings below."
          : "Assistant connected to AgentTrust Open Agentic Web runtime.";
      }
      if (!needsKey) {
        const first = document.querySelector("#ns-msgs .ns-msg.bot");
        if (first) first.textContent = AgentTrustRuntimeMount.GREETING;
      }
      return booted.engine;
    } catch (err) {
      if (status) {
        status.textContent = "Browser runtime unavailable; deterministic scanner workbench remains fully operational.";
      }
      console.error("AgentTrust runtime boot failed:", err);
      return null;
    }
  }
}

if (typeof document !== "undefined" && document.querySelector("#agent-app")) {
  AgentTrustRuntimeMount.start();
}
