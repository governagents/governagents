---
name: investigate
description: "Systematic debugging: reproduce, keep the scope small, test one hypothesis at a time and fix the root cause, never just the symptom. Use when something is broken, a test fails, there is an error or a stack trace, or it worked yesterday and not today."
---
<!-- Govern Agents starter skill investigate v1. Free to use and change (Apache-2.0); rewritten from gstack (MIT), see NOTICE.md. -->

# Investigate: find the root cause before fixing

Use this when something is broken: an error, a failing test, a crash, wrong output, or "it worked yesterday". The rule: no fix without a root cause you can explain.

## 1. Understand the failure

- Write down the exact symptom: the error message, the stack trace, the failing test or the wrong output, and how to reproduce it.
- Reproduce it yourself. If you cannot, say what you tried and ask for what is missing (logs, input, environment).
- Find when it started: recent commits (`git log`), deploys, dependency or configuration changes. A last known good version narrows the search quickly (`git bisect` when the history is long).

## 2. Keep the scope small

- Name the module or folder the bug is in, and keep edits there until the cause is found. If the freeze skill is installed, offer to set that boundary.
- Leave refactoring, package upgrades and tidying of unrelated code for later.

## 3. Look for the pattern

- Read the code path from the entry point to the failure, not only the line in the stack trace.
- Compare with a working case: a similar function that works, the same input on an older version, a passing test next to the failing one.
- Common causes: a changed assumption about the shape of input or about empty values; ordering or timing (races, async work not awaited); state left over between runs; differences between environments (versions, configuration, time zone, locale); caching.

## 4. Test one hypothesis at a time

- State it: "the cache returns an old value after X because Y".
- Predict what you will see if it is right, then check with the smallest experiment: a log line, a breakpoint, a focused test.
- If it is wrong, cross it off and say so. After three wrong hypotheses, stop, sum up what you know and ask the person before going further.

## 5. Fix

- When the project has tests, first write one that fails because of the bug.
- Make the smallest change that fixes the cause, not the symptom.
- Run the new test and the related suite. Remove temporary logging.

## 6. Report

- The root cause, in one or two sentences.
- The fix and the files changed.
- How it was checked (the tests run and their results).
- Anything still uncertain, and any related risk noticed along the way.
