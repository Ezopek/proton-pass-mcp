# Contributing

Thank you for looking at proton-pass-mcp. This page says how to propose a change.

## Open an issue first

Please open an issue before you write code, so that we can agree on what is worth building and how it fits. The issue forms ask for what is
needed. Small fixes, such as a typo or a broken link, may come straight as a pull request.

The maintainer may carry an agreed change in his own pull request, with the contributor's authorship kept.

Pull requests must pass the `gate` check and the required review check; how to build and test locally is in
[docs/development.md](docs/development.md). Security problems are not reported in a public issue; follow the security policy of this account.

## AI-assisted contributions

Contributions written with the help of an AI tool are welcome, with a one-line disclosure in the issue or the pull request. The contributor
understands the change and answers for it. Agents that open issues or pull requests without a person reading each one are not accepted.

## Conduct

Be civil. The maintainer may hide comments or block accounts that are not.

## How this project is made

Most commits are written and reviewed by AI coding agents, under the maintainer's direction and review rules. The maintainer decides what is
built and publishes each release, and each minor release is tested by hand against test accounts.

## Scope of this repository

proton-pass-mcp is an MCP server for Proton Pass over the community [`proton-cli`](https://github.com/roman-16/proton-cli) command line. It
searches a vault, uses secrets in processes and in a browser sign-in without showing them to the model, reads a value back only on request,
creates and updates logins and notes, moves items to the trash and back, and manages email aliases, on `linux/amd64` and `windows/amd64`. The
tools are in [docs/tools.md](docs/tools.md).

It deliberately does not:

- delete an item or alias for good, empty the trash or create a vault;
- return a secret value from any tool but `read_login` and `read_note`, or from a vault whose `read` list does not name the field;
- act on a vault whose permission is off: every permission is off until the configuration file turns it on;
- take a backend command, a provider or a configuration path from the client;
- support another password manager, or a system other than the two above.

A change that adds one of these needs an issue and a decision first.
