import { spawnSync } from "node:child_process"
import { isAbsolute } from "node:path"
import { fileURLToPath } from "node:url"

const adapter = fileURLToPath(new URL("../session_start.py", import.meta.url))

export default {
  id: "humaux-startup-opencode",
  async setup(ctx) {
    const plan = process.env.HUMAUX_OPENCODE_STARTUP_PLAN
    if (ctx.app.version !== "2.4.4" || !plan || !isAbsolute(plan)) return

    function dispatch(hook_event_name, session_id, source) {
      const result = spawnSync("python3", ["-B", adapter, "--plan", plan, "--host", "H-08"], {
        input: JSON.stringify({ hook_event_name, session_id, source, cwd: process.cwd() }),
        encoding: "utf8",
        timeout: 18_000,
      })
      if (result.status !== 0 || !result.stdout) return
      try {
        const frame = JSON.parse(result.stdout)?.hookSpecificOutput
        if (frame?.hookEventName === "SessionStart" && typeof frame.additionalContext === "string") {
          return frame.additionalContext
        }
      } catch {
        return
      }
    }

    let session
    await ctx.session.hook("context", (event) => {
      if (!/^ses_[A-Za-z0-9_-]+$/.test(event.sessionID) || session) return
      session = event.sessionID
      const first = event.messages.length === 1 && event.messages[0].role === "user"
      const text = dispatch("SessionStart", session, first ? "startup" : "resume")
      if (text) event.system.push({ type: "text", text })
    }, { providerID: "local" })

    return () => {
      if (session) dispatch("SessionEnd", session, "end")
    }
  },
}
