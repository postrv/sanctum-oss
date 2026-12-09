// Cline VS Code executable hook. Decode the extension's JSON-stringified parameters.
function decode(value) {
  if (typeof value !== "string") return value;
  try { return JSON.parse(value); } catch { return value; }
}

try {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > 1048576) throw new Error("Cline hook input exceeds 1 MiB");
    chunks.push(chunk);
  }
  const raw = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  const event = raw[__CLINE_EVENT__];
  if (!event || typeof event.parameters !== "object" || event.parameters === null) {
    throw new Error("Invalid Cline tool event");
  }
  const args = Object.fromEntries(Object.entries(event.parameters).map(([k, v]) => [k, decode(v)]));
  const cwd = Array.isArray(raw.workspaceRoots) && raw.workspaceRoots.length === 1 && typeof raw.workspaceRoots[0] === "string" && raw.workspaceRoots[0].length > 0
    ? raw.workspaceRoots[0]
    : process.cwd();
  toolCheck("cline", event.toolName, args, cwd, __CLINE_POST__, event.result);
  process.stdout.write(JSON.stringify({cancel: false}));
} catch (error) {
  process.stdout.write(JSON.stringify({cancel: true, errorMessage: String(error.message || error)}));
}
