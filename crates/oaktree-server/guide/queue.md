# Merge queue and broken branches

These are rules of a repository, set with `oak repo set-policy`:

- `checks_before_landing`: a change lands only after `required_checks` passed.
- `merge_queue`: reviews are tested together, in order, up to `queue_batch` at a time. If the group fails, it is split until the culprit is found. The others land.
- `revert_broken`: when a check fails on a protected branch after landing, earlier changes are tested to find the one that broke it, and that one is undone. This is done in the name of whoever turned the rule on.

Things to know:

- While a branch is broken, one search runs for each pipeline.
- The permission to undo in your name lasts a year. Set the rule again to renew it.
- `oak review show-queue` shows what is waiting, and `oak breakage list` what was found.
