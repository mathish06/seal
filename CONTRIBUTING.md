# Contributing

Thank you for your interest in Seal.

**Code from outside is not accepted for now.** Accepting it would need a contributor license agreement, which does not exist yet. Until then, pull requests are closed without being merged, however good they are.

What helps:

- **A security flaw**: report it in private, see [SECURITY.md](SECURITY.md).
- **A bug, or a sentence that claims too much**: open an issue. Say what you did, what you expected and what happened. Never attach the proof of a real file: it holds the salt.
- **Another implementation**: the proof format is described in the [README](README.md#proof-format-version-1), with its complete rules in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (section 5, in French), and `tests/vectors/` holds frozen inputs and expected results. Tell us in an issue if a vector and the text disagree.

You are free to fork the project under its licenses: [AGPL-3.0-or-later](LICENSE), and [Apache-2.0](verifier/LICENSE) for `verifier/`.
