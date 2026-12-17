---
name: freeze
description: "Keep file edits inside one folder for the rest of the session. Use when the person says freeze, restrict edits or only edit this folder, or while debugging one module so unrelated code is not changed."
---
<!-- Govern Agents starter skill freeze v1. Free to use and change (Apache-2.0); rewritten from gstack (MIT), see NOTICE.md. -->

# Freeze edits to one folder

Use this when the person wants changes kept to one part of the repository, for example while debugging one module, so nothing unrelated gets changed along the way.

## Set the boundary

1. Ask which folder edits are allowed in, unless the person already said.
2. Resolve it to a path from the repository root and repeat it back: "Edits are now limited to `<folder>/`."
3. Keep the boundary for the rest of the session. Treat the folder as a prefix with a trailing slash, so `src/api/` does not also allow `src/api-old/`.

## While the boundary is set

- Create, edit, rename or delete files only inside the folder.
- Reading files, searching and running tests anywhere is fine.
- The boundary covers every way of changing a file: shell commands (`sed -i`, redirection with `>`, `mv`, `cp`, scripts) count the same as editing.
- If the fix needs a change outside the folder, stop and say which file and why. Make the change only if the person agrees, for that file.

## Changing or ending it

- Using freeze again with a new folder replaces the boundary.
- The unfreeze skill, or the end of the session, removes it.

This is a working agreement, not a security control: Govern Agents' policies and approvals are what enforce access.
