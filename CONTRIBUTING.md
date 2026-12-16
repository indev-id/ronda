# Contributing

Thanks for helping. Every kind of help counts: a bug report, a better sentence in the
docs, a new line in the catalog.

## Open an issue

- **Search first.** Someone may have been there already.
- **One problem per issue**, with the command you ran and what you expected.
- **Issues are public.** Remove tokens, webhook addresses and private project names.
- **A security problem in Ronda** is reported [privately](SECURITY.md), never as an issue.
- **A question?** Ask in [Discussions](https://github.com/indev-id/ronda/discussions).

Issues without enough information to repeat the problem get the label `needs info`.
We may close them if no answer comes within 30 days. You can always reopen the topic.

## Send a pull request

1. For anything bigger than a small fix, **open an issue first** and wait for a yes.
2. Keep it to one change, and add a test when behaviour changes.
3. Run the checks:

   ```bash
   cargo fmt
   ```

   ```bash
   cargo clippy --all-targets -- -D warnings
   ```

   ```bash
   cargo test
   ```

4. Say what changes for the user, and how you tested it.

A good first one: [add a project to the catalog](docs/development.md#adding-a-project-to-the-catalog).
The [development guide](docs/development.md) explains where everything is.

**Used AI to write it?** Fine. You should understand every line and have run it yourself.

## What fits Ronda

- A terminal tool, configured in YAML. No web interface.
- It finds and explains. It doesn't change your code.
- No AI inside, no telemetry, and no account needed to start.

## License

Ronda is under the [GPL-3.0-or-later](LICENSE). By contributing you agree that your
work is published under it too. You keep your copyright.

Please be kind: the [code of conduct](CODE_OF_CONDUCT.md) applies everywhere here.
