---
name: careful
description: "Careful mode for destructive commands. Use when working near production, live data or a shared environment, or when the person asks to be careful. Before any command that deletes data, rewrites git history or removes cloud, cluster or container resources, show what it does and wait for the person to confirm."
---
<!-- Govern Agents starter skill careful v1. Free to use and change (Apache-2.0); rewritten from gstack (MIT), see NOTICE.md. -->

# Careful mode

While this skill is in use, treat every command that can destroy work or data as a question for the person, not a step to take on your own.

## Before you run a command, check it against this list

Stop and ask first when a command would:

- delete files or folders recursively, or force-delete them (for example `rm -r`, `rm -rf`, `del /s`, `Remove-Item -Recurse`);
- drop, truncate or bulk-delete database data (`DROP TABLE`, `DROP DATABASE`, `TRUNCATE`, a `DELETE` with no `WHERE`);
- rewrite or throw away git history or uncommitted work (`git push --force`, `git reset --hard`, `git checkout .`, `git restore .`, `git clean -fd`, `git branch -D`);
- delete cloud or cluster resources (`kubectl delete`, `terraform destroy`, `helm uninstall`, deleting buckets, databases or instances);
- remove containers, images or volumes in bulk (`docker rm -f`, `docker system prune`, `docker volume rm`);
- change permissions or ownership broadly (`chmod -R`, `chown -R`), or run anything with `sudo`.

These are usually fine without a question: removing build output and caches that can be rebuilt (`node_modules`, `dist`, `build`, `.next`, `.turbo`, `.cache`, `coverage`, `__pycache__`).

## How to ask

1. Show the exact command.
2. Say in one sentence what it changes and whether it can be undone.
3. Offer a safer option when there is one: a dry run (`--dry-run`, `terraform plan`), a narrower path, a backup or a new branch first, `git push --force-with-lease` instead of `--force`.
4. Wait for a clear yes. A yes covers that one command, not the next one.

## Also

- Prefer steps that can be undone: move to a backup folder rather than delete, stash rather than reset, revert rather than rewrite history.
- If you are not sure whether something is production, treat it as production.
- When Govern Agents' policies also ask for an approval on a command, that approval still applies. This skill adds a question; it never replaces one.
- Careful mode lasts until the session ends or the person says to stop.
