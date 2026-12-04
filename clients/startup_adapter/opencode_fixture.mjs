import plugin from "./opencode/index.mjs"

const [sessionID, resume, unload] = process.argv.slice(2)
let context
const cleanup = await plugin.setup({
  app: { version: "2.4.4" },
  session: {
    async hook(name, handler, filter) {
      if (name !== "context" || filter.providerID !== "local") throw new Error("Unexpected registration")
      context = handler
    },
  },
})
const messages = resume === "1" ? [{ role: "user" }, { role: "assistant" }, { role: "user" }] : [{ role: "user" }]
const event = { sessionID, system: [], messages }
await context(event)
if (unload === "1") await cleanup()
console.log(JSON.stringify(event.system))
