# Mutation testing of the decision code

A mutation run changes the code one small step at a time (a `==` becomes `!=`, a constant changes, a check disappears) and runs the tests
again. A *killed* mutant was noticed by a test; a *survivor* was not, so either a test is missing or the change makes no difference.

The run is **advisory**. It never fails a pull request, it is not the `gate` job and no branch rule waits for it. Its only job is to show
where an assertion is too weak in the code that decides what a login may be filled into.

## Scope

Only the decision code where a wrong result releases a secret or changes the wrong thing: the browser login (a secret typed into the wrong place), the permission lookup
that every read, search, fill, create, update and trash goes through (a value or a title returned, or an item written or trashed, for a vault that did not allow it), the entry title that a read must name (a value returned for another entry than the one the person approved), the masking of `run_with_secret`
(a value left in the output of a command), the argv of the trash verbs (one item trashed or restored, never a whole vault) and the decisions of the alias tools (an alias in the wrong mailbox, a second alias made by a retry, the wrong item switched off, a contact's reverse address taken from the wrong row, a mailbox change that is not the one asked for).

The run uses [gremlins](https://github.com/go-gremlins/gremlins) (`.github/workflows/mutation-go.yml`, pinned version, one job per package, never red
on survivors):

| package | decision code |
|---|---|
| `internal/core` | permissions, titles, aliases, the choice of the login by the page's origin |
| `internal/fill` | the browser fill and its result codes |
| `internal/cdp` | the choice of the one tab with the origin |
| `internal/backend/community` | the argv shapes the adapter can start, and the parsers |
| `internal/secretrun` | the arguments of `run_with_secret` and the masking of its output |

Not in scope: the MCP transport and the tool table, and the process boundary of `run_with_secret` (`internal/child`: process groups, pipes and time
limits give mostly mutants that end by timeout; the process tests check them on real processes). A later stage adds the packages it writes or changes
to the `package` list of the workflow.

## Run it

```
go install github.com/go-gremlins/gremlins/cmd/gremlins@v0.6.0
gremlins unleash ./internal/secretrun
```

The tool is a development tool only: nothing of it is part of the module. The same command runs in CI on every pull request.

## Classifying survivors

Each survivor is one of:

- **B**: a different result for an input that can occur. It gets a test in the same pull request.
- **C**: diagnostic only (the text of an error that is dropped on purpose).
- **D**: equivalent: no input makes the mutant behave differently from the original.
- **E**: an artefact of the tool.

A pull request that changes the decision code says, for the survivors it leaves, which class they are and why in one line. A D in the code
that masks values or checks permissions needs a short reason why no input exists.

## If the tool stops working

Pin the previous version in the workflow. The run is advisory, so a broken tool never blocks a change.
