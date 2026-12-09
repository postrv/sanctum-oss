import { isAbsolute } from "node:path";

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
  const roots = raw.workspaceRoots;
  if (!Array.isArray(roots) || roots.length !== 1 ||
      typeof roots[0] !== "string" || !isAbsolute(roots[0])) {
    throw new Error("Cannot select a single policy workspace for this Cline event");
  }
  const cwd = roots[0];
  toolCheck("cline", event.toolName, args, cwd, __CLINE_POST__, event.result);
  process.stdout.write(JSON.stringify({cancel: false}));
} catch (error) {
  process.stdout.write(JSON.stringify({cancel: true, errorMessage: String(error.message || error)}));
}
