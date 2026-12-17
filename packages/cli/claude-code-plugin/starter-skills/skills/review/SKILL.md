---
name: review
description: "Pre-merge review of the current branch's diff for problems tests miss: data safety, trust boundaries, side effects, races, error handling, secrets and compatibility. Use when asked to review a change, a pull request or a diff, or before merging."
---
<!-- Govern Agents starter skill review v1. Free to use and change (Apache-2.0); rewritten from gstack (MIT), see NOTICE.md. -->

# Pre-merge code review

Review the current branch's changes before they are merged, looking for the problems tests usually miss. Fix only what the person approves.

## 1. Get the change

- Find the base branch (usually `main`; check the repository's default branch if unsure).
- Read the full diff against it (`git diff <base>...HEAD`) and the list of changed files. If there is no diff, say so and stop.
- Read enough of each changed file around the diff to understand it, not only the changed lines.

## 2. Critical pass

Look for these, in this order:

1. **Data safety.** SQL built by joining strings; migrations that lock or rewrite large tables, drop columns still in use, or cannot be rolled back; updates or deletes without a narrow filter.
2. **Trust boundaries.** Input from users, webhooks, files or model output used without validation in queries, shell commands, file paths, redirects or HTML; a new route or action with no authorization check.
3. **Side effects.** Writes, payments, emails or outside calls that can run twice on a retry, run before a check that should come first, or run inside a transaction that later rolls back.
4. **Concurrency.** Read-then-write races, missing locks or unique constraints, state shared between requests.
5. **Errors.** Exceptions caught and dropped, error paths that leave data half-written, timeouts with no handling.
6. **Secrets and privacy.** Credentials in the diff; personal data in logs or analytics.
7. **Compatibility.** Changed API responses, configuration names, environment variables or database columns that deployed clients still use.

Then a lighter pass: tests for the new behaviour (including the failure path), dead code, duplicated logic, naming, and documents or comments the change made wrong.

## 3. Sort each finding

- **Fix now**: small, low-risk fixes with one obvious correct change.
- **Ask**: anything that changes behaviour, design or scope, or has more than one reasonable fix.
- **Note**: minor points worth mentioning that need no change.

Call something a bug only when you can point at the line and the input that breaks it. If you are not sure, say what you would check.

## 4. Report and fix

- List the findings under Fix now, Ask and Note, each with its file and line and one or two sentences.
- Ask the person which to apply. Apply only those, run the relevant tests and say what passed.
- Merging, pushing and deploying are not part of the review.
