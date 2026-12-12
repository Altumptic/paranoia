Draft, not posted.

# Metrics

Re-check before use: that the `gh api` calls below still work with the account used (traffic needs push access to the repository), and that no measurement has been added to the product since this was written. This file is a plan; it holds no results.

## Principle

Measure from the outside only. Paranoia makes no network connection on its own and that is a product promise ([PSB.md](../PSB.md) P2, [PRIVACY.md](../PRIVACY.md)). Nothing in this plan adds telemetry, analytics, tracking pixels, update pings or a counter to the product, the app, the CLI, the MCP server, the README or any site we control. The update check stays one request to GitHub's release list that is not tied to the user.

## What to count

Collected by hand, weekly, into a file outside the repository (a spreadsheet the owner keeps):

| Number | How | Notes |
| --- | --- | --- |
| Stars | `gh api repos/Altumptic/paranoia --jq .stargazers_count` | A vanity number; track it, do not chase it |
| Forks, watchers | same call, `.forks_count`, `.subscribers_count` | |
| Views and unique visitors | `gh api repos/Altumptic/paranoia/traffic/views` | Last 14 days only: record every week or it is lost. Needs push access |
| Clones | `gh api repos/Altumptic/paranoia/traffic/clones` | CI and bots clone too |
| Referrers | `gh api repos/Altumptic/paranoia/traffic/popular/referrers` | Tells which post worked |
| Popular paths | `gh api repos/Altumptic/paranoia/traffic/popular/paths` | Do people read VERIFICATION.md or only the README? |
| Release download counts | `gh api repos/Altumptic/paranoia/releases --jq '.[] | {tag: .tag_name, assets: [.assets[] | {name, download_count}]}'` | Counts include our own checks and mirrors. Per-asset numbers show the platform split |
| Issues and pull requests from outside | `gh issue list`, `gh pr list` by author | Count real reports, not bot pull requests |
| Time to first response on an issue | by hand | Target in [../../SECURITY.md](../../SECURITY.md) for security reports; set one for others |
| Package-manager install counts | whatever the manager publishes, only once a package exists | None exist today. Do not promise one |

Do not use: link shorteners with analytics, UTM parameters in links to the repository, tracking pixels in posts, or surveys that collect personal data.

## What success looks like

Targets are guesses to be adjusted after the first two weeks of real numbers; they are written down now so that the decision rules below are not invented afterwards. TODO-VERIFY against actual baseline before relying on any figure.

| Horizon | Good | Fine | Worrying |
| --- | --- | --- | --- |
| 30 days | At least 3 outside issues that are real bug reports; the release assets downloaded on all three desktop platforms; someone outside reproduces the verification steps | Stars grow steadily; a few downloads on every platform | No outside issue, traffic only from the launch day |
| 60 days | An outside pull request or a reproduced "pseudocode differs from the CPU" report; a second release with fixes from reports | Returning visitors to docs pages | Downloads fall to near zero after launch week |
| 90 days | A package-manager entry or an awesome-list entry exists; at least one external write-up or talk that we did not ask for | Steady weekly traffic | Stars rise but there are no issues or downloads (attention without use) |

Success is use and reports from the target audience, not stars.

## When to change tactics

| Signal | Change |
| --- | --- |
| Many views, few release downloads | The install path is the problem: look at SmartScreen and Gatekeeper friction ([faq.md](faq.md)), and at the README top section, before posting anywhere else |
| Downloads on one platform only, with issues about the others | Pause promotion for the other platforms and fix them first |
| Issues dominated by one crash or install failure | Stop posting; release a fix; then continue |
| A referrer sends most of the traffic and converts | Write the next piece for that audience |
| Criticism is about a claim that is wrong | Correct the text in the repository the same day and say so where it was posted |
| Nothing after the 30-day mark | Do not repeat the same post. Publish something new and measured (a new comparison, a fixed x86 number) instead |

## Sources

- [../PSB.md](../PSB.md)
- [../PRIVACY.md](../PRIVACY.md)
- [../../SECURITY.md](../../SECURITY.md)
- [../RELEASING.md](../RELEASING.md)
- GitHub REST API documentation for traffic and releases (official source; check the current page)
