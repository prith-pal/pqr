# Contributing

## Workflow
- One change = one pull request = one squash commit on `main`.
- Squash merge only. The squash commit title is the PR title.

## Commit and PR Titles

Titles follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/):

```text
<type>(<optional scope>): <title>
```

Examples:

```text
feat: encrypt text and stdin with your key
fix: exit 3 on truncated messages
feat(ts): run the package on Node as well as Bun
```

| Type | Use for |
|:--|:--|
| `feat` | A new user-facing capability |
| `fix` | A bug fix |
| `refactor` | A code change that neither fixes a bug nor adds a feature |
| `perf` | A performance improvement |
| `test` | Adding or fixing tests |
| `docs` | Documentation only |
| `build` | Build system or dependencies (`Cargo.toml`, `Cargo.lock`) |
| `ci` | CI workflows |
| `chore` | Maintenance outside `src/` and tests |
| `revert` | Reverting an earlier commit |

| Scope | Use for |
|:--|:--|
| (none) | The Rust CLI |
| `ts` | The TypeScript package in `src/src_ts/` |

- Breaking changes add `!` after the type or scope: `feat(cli)!: …`.
- Commits during review may be informal (`fix: address review`). The squash folds them.
- Keep the `Co-Authored-By` trailer of the agent that wrote the change.

## Quality Gate (every PR)

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
cd src/src_ts && bun test && bun run test:node
```

- Tests, README usage, and a CHANGELOG `[Unreleased]` line ship in the same PR as the feature.
