# Governance

## Today

Terrako has one maintainer: the owner of the Altumptic organisation on GitHub, which owns `Altumptic/Terrako` (formerly `Altumptic/paranoia`; the old address redirects). There is no foundation, steering committee or company board behind the project, and no other person holds merge rights.

## How decisions are made

- Day to day, the maintainer decides what is merged and released. Changes arrive as pull requests that must pass CI.
- Direction is written down in [docs/ROADMAP.md](docs/ROADMAP.md), release rules in [docs/RELEASING.md](docs/RELEASING.md), design limits in [docs/SECURITY-DESIGN.md](docs/SECURITY-DESIGN.md). A proposal that conflicts with the rules in [CONTRIBUTING.md](CONTRIBUTING.md) (no network, no telemetry, no panics on input) is declined whatever its other merit.
- Anyone may propose a change in an issue or a pull request. The maintainer answers with a decision and a reason; disagreement is discussed in the same thread.
- Security reports follow [SECURITY.md](SECURITY.md). Conduct matters follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Becoming a maintainer

There is no fixed track yet, because there are no other contributors with a history to judge. The intended path:

1. Several merged pull requests that follow CONTRIBUTING.md and come with tests.
2. Courteous, useful review of other people's changes.
3. The maintainer invites you in an issue or pull request, and you accept in the open. Merge rights are first granted for the area you worked in.

## Adding a second reviewer

When a second maintainer exists, their name will be recorded here and a CODEOWNERS file added. From then on, changes to security-sensitive paths (`apps/desktop/electron/`, `crates/paranoia-cli/src/mcp.rs`, the release workflows) are meant to be reviewed by someone other than their author. That is a goal, not today's practice: with one maintainer, the maintainer's own pull requests are not reviewed by a second person.

## If the maintainer steps away

The code stays Apache-2.0 under [LICENSE](LICENSE) and anyone may fork it. No further succession plan exists.
