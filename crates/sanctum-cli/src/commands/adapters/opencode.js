// OpenCode v2 server plugin.
import { Plugin } from "@opencode/plugin";
export default Plugin.define({
  id: "sanctum.firewall",
  async setup(ctx) {
    // One plugin instance may receive events for sessions in different worktrees.
    async function sessionDirectory(event) {
      const session = await ctx.session.get({sessionID: required(event.sessionID, "the session")});
      return required(session.location?.directory, "the session workspace");
    }
    await ctx.tool.hook("execute.before", async event => {
      toolCheck("opencode", event.tool, event.input, await sessionDirectory(event));
    });
    await ctx.tool.hook("execute.after", async event => {
      if (event.status === "completed") {
        toolCheck("opencode", event.tool, event.input, await sessionDirectory(event), true, event.result?.output ?? event.result);
      }
    });
  },
});
