---
name: unfreeze
description: "Remove the edit boundary set by the freeze or guard skill so edits are allowed anywhere again. Use when the person says unfreeze, unlock edits or remove the folder limit."
---
<!-- Govern Agents starter skill unfreeze v1. Free to use and change (Apache-2.0); rewritten from gstack (MIT), see NOTICE.md. -->

# Unfreeze edits

Use this to remove the edit boundary that the freeze or guard skill set, without ending the session.

1. Say which boundary was set, if any (for example "Edits were limited to `src/api/`.").
2. Remove it. From now on, edits are allowed anywhere the person's request and Govern Agents' policies allow.
3. If no boundary was set, say so; nothing changes.

Careful mode, if guard turned it on, stays on. To keep edits within a different folder, use the freeze skill again.
