# Development

```bash
cargo test
```

```bash
cargo clippy --all-targets -- -D warnings
```

Tests need no network: [tests/scan.rs](../tests/scan.rs) plays every data source
with a local server. [tests/docs.rs](../tests/docs.rs) loads all YAML in the
documentation and fails when the schema is out of date. Update it with:

```bash
cargo run -- schema > schema/ronda.schema.json
```

## Structure

| Path | Responsibility |
| --- | --- |
| `src/version.rs` | Parsing and comparing versions, ranges |
| `src/package.rs`, `src/catalog.rs` | Naming components, built-in knowledge |
| `src/config.rs` | Configuration, validation, schema |
| `src/detect/` | Reading lock files, manifests and Dockerfiles, without I/O |
| `src/repository.rs` | Reading folders and downloading repositories |
| `src/add.rs` | `ronda add` |
| `src/sources/` | One client per public service |
| `src/analysis.rs` | Decisions without I/O: merging, updates, fixes |
| `src/plan/`, `src/npm_range.rs` | What to do: actions and commands for every package manager |
| `src/history.rs` | What changed since an earlier scan |
| `src/cache.rs` | Saved answers from GitHub and NVD |
| `src/scan.rs` | Runs the sources and assembles the report |
| `src/event.rs`, `src/state.rs` | Individual findings, and which were sent |
| `src/notify/`, `src/render.rs` | Messages and reports |
| `src/watch.rs`, `src/cli.rs` | Daemon and commands |

## Adding a project to the catalog

Add a line to [catalog/catalog.yaml](../catalog/catalog.yaml). Check that the `cpe`
returns results on NVD and that the `eol` page exists, then run
`ronda check owner/name@VERSION` with an old version.

## Brand

`assets/brand/` holds the banner, the social image and the logo of Indev.
Change `build.py` there and run it to draw the images again. The logo comes from
indev.id and stays as it is.

## Releasing

1. Set the version in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, add a
   section with that version to `CHANGELOG.md`, commit.
2. Push a matching tag, e.g. `v0.1.0`.

The release workflow builds the binaries, publishes them with checksums as a GitHub
release and pushes the image to the GitHub container registry. It also pushes to
[Docker Hub](https://hub.docker.com/r/indevid/ronda) if the repository has the secret
`DOCKERHUB_TOKEN` and the variable `DOCKERHUB_USERNAME`. The text shown there is
[docker-hub.md](docker-hub.md); copy it over when it changes. The workflow then installs the
release with `install.sh` on Linux and macOS. The names of the archives are part of
that script, so change both together.
