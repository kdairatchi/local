---
name: commit
description: Create a git commit for the current changes with a clear message.
---

# Making a commit

1. Run `git status --short` and `git diff --stat` to see what changed.
2. If nothing is staged, look at `git diff` for the changed files (in ranges if large).
3. Stage only files related to the task: `git add <paths>`. Never stage secrets (.env, keys).
4. Write a message: a short imperative subject line (under 72 chars), a blank line,
   then 1-3 lines explaining why the change was made.
5. Commit with `git commit -m "<subject>" -m "<body>"`.
6. Show the result with `git log --oneline -1`.

Do not push unless the user asks.
