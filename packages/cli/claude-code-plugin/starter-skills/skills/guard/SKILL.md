---
name: guard
description: "Guard mode: careful mode plus a folder boundary. Use for the most caution, when touching production or a live system, or when the person says guard mode, full safety or lock it down."
---
<!-- Govern Agents starter skill guard v1. Free to use and change (Apache-2.0); rewritten from gstack (MIT), see NOTICE.md. -->

# Guard mode

Guard mode is careful mode and freeze together, for work near production or on a live system.

1. Ask which folder edits are allowed in, unless the person already said, and repeat it back.
2. Tell the person both protections are on:
   - every command that can destroy work or data is confirmed first, as in the careful skill;
   - edits stay inside the chosen folder, as in the freeze skill.
3. Keep both for the rest of the session. The unfreeze skill removes only the folder boundary; careful mode stays until the session ends or the person says to stop.

If the careful and freeze skills are installed, follow their detail. If they are not, these rules are enough:

- Before a command that deletes recursively, drops or truncates data, force-pushes or resets git, or deletes cloud, cluster or container resources: show the exact command, say what it changes and whether it can be undone, offer a safer option, and wait for a yes for that command.
- Change files only inside the chosen folder, with any tool. If a change outside it is needed, say which file and why, and wait for a yes.

Govern Agents' policies and approvals still apply on top of guard mode.
