// Shared by the native OpenCode and Cline adapters.
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

const executable = __SANCTUM_EXECUTABLE__;

function required(value, description) {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error("Sanctum could not identify " + description);
  }
  return value;
}

function inspect(harness, action, tool, args, cwd, response = null) {
  const result = spawnSync(executable, ["hook", action, "--harness", harness], {
    cwd, encoding: "utf8", timeout: 15000, maxBuffer: 1048576,
    input: JSON.stringify({tool_name: tool, tool_input: args, tool_response: response}),
    windowsHide: true, shell: false,
  });
  if (result.error) throw new Error("Sanctum hook unavailable: " + result.error.message);
  let decision;
  try { decision = JSON.parse(result.stdout); } catch { throw new Error("Invalid response from Sanctum"); }
  if (result.status !== 0 || decision.decision !== "allow") {
    throw new Error(decision.reason || "Blocked by Sanctum policy");
  }
}

function toolCheck(harness, tool, args, cwd, post = false, response = null) {
  required(tool, "the tool name");
  required(cwd, "the workspace directory");
  const check = (action, input, name = tool) => inspect(harness, action, name, input, cwd, response);
  if (post) {
    if (["bash", "shell", "run_commands", "execute_command"].includes(tool)) {
      check("post-bash", args);
    } else if (tool === "use_mcp_tool") {
      const name = required(args.server_name, "the MCP server");
      const method = required(args.tool_name, "the MCP tool");
      check("post-mcp", args.arguments ?? {}, "mcp__" + name + "__" + method);
    } else if (!["read", "read_file", "read_files", "write", "write_to_file", "edit", "editor", "replace_in_file", "apply_patch", "patch"].includes(tool)) {
      check("post-mcp", args);
    }
    return;
  }
  switch (tool) {
    case "bash": case "shell": case "execute_command": case "run_commands": {
      const values = args.commands ?? args.command ?? args.cmd ?? args;
      for (const item of nonemptyArray(values)) {
        const command = required(item?.command ?? item, "the command");
        // Structured argv cannot be represented faithfully by concatenating it into shell text.
        if (item?.args?.length) throw new Error("Sanctum cannot evaluate structured command arguments");
        check("pre-bash", {...args, command});
        if (args.workdir && resolve(cwd, args.workdir) !== cwd) {
          inspect(harness, "pre-bash", tool, {...args, command}, resolve(cwd, args.workdir));
        }
      }
      return;
    }
    case "read": case "read_file": case "read_files":
    case "write": case "write_to_file": case "edit": case "editor": case "replace_in_file": {
      const read = ["read", "read_file", "read_files"].includes(tool);
      const values = args.files ?? args.file_paths ?? args.paths ?? args;
      for (const item of nonemptyArray(values)) {
        const path = required(item?.path ?? item?.filePath ?? item?.file_path ?? item, "the file path");
        const fields = typeof item === "object" ? {...args, ...item} : args;
        check(read ? "pre-read" : "pre-write", {
          ...fields, file_path: resolve(cwd, path),
          content: fields.content ?? fields.newString ?? fields.new_string ?? fields.diff ?? JSON.stringify(fields),
        });
      }
      return;
    }
    case "apply_patch": case "patch": {
      const command = required(args.patchText ?? args.input ?? args.patch ?? args, "the patch");
      check("pre-patch", {command});
      return;
    }
    case "use_mcp_tool": {
      const name = required(args.server_name, "the MCP server");
      const method = required(args.tool_name, "the MCP tool");
      check("pre-mcp", args.arguments ?? {}, "mcp__" + name + "__" + method);
      return;
    }
    default:
      // Send custom and other tools through the configured generic tool policy.
      check("pre-mcp", args);
  }
}

function nonemptyArray(value) {
  const items = Array.isArray(value) ? value : [value];
  if (!items.length) throw new Error("Sanctum received an empty tool invocation");
  return items;
}
