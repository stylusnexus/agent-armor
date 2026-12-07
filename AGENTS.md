# AGENTS.md

Instructions for AI coding agents working in this repo. Humans: see [CONTRIBUTING.md](CONTRIBUTING.md).

## What this is

Agent Armor (`@stylusnexus/agentarmor`) is an open-source TypeScript library that detects AI Agent Traps in text an agent reads (the Google DeepMind taxonomy, Franklin et al., 2026). A scan runs detectors over the content and returns threats, a risk level and sanitized text. Node >= 18, MIT.

## Commands

```bash
npm run typecheck      # tsc --noEmit
npm run lint           # eslint src/
npm run test:run       # vitest, all tests
npm run build          # tsup (CJS + ESM + types)
npm run eval:gate      # detection and false-positive floors (scripts/eval/thresholds.json)
npm run check:docs     # README counts match the eval output
npx tsx scripts/eval/run-eval.ts   # full eval report
```

The ML companion package is in `packages/ml/` with its own `npm run build|test|typecheck`.

## Layout

- `src/agent-armor.ts`: the `AgentArmor` class and scan pipeline.
- `src/detectors/`: detectors. `pattern-detector.ts` runs the pattern database.
- `src/patterns/default-patterns.ts`: the shipped detection rules (regex strings, versioned, remotely updatable).
- `src/patterns/matchers/`: hand-written exact matchers for regexes that backtrack badly (see below).
- `scripts/eval/`: eval samples (adversarial and benign) and the committed gate floors.
- `site/`: the website; `site/api/` is generated TypeDoc output.

## Rules that are easy to break

- **Detection must not change by accident.** Run `npm run eval:gate` for any change to patterns, detectors or thresholds. Never lower a floor in `thresholds.json` or add a benign exemption to make a change pass.
- **Keep scan time linear.** `src/__tests__/pattern-time-budget.test.ts` runs every pattern against 200,000 characters of adversarial input and fails any that takes over a second. Do not "fix" a slow regex with length caps or stop-at-next-token rewrites: padding or a nested token then evades detection. Write an exact matcher instead, following `.agents/skills/write-matcher/SKILL.md`.
- **Editing a regex that has a matcher drops the matcher** (the binding is the exact regex source, flags and extract group). The new regex must pass the speed test on its own, or get a new matcher with `src/__tests__/matchers-equivalence.test.ts` passing.
- **Scans fail closed.** Input over `maxInputLength` (default 1,000,000 characters) is not scanned and returns a not-clean result.
- **Pattern changes need review.** This is security code: have a human review every pattern or matcher change, and an independent adversarial check where you can.
- **Add benign and adversarial eval samples** for any new detection, in `scripts/eval/samples.ts`.
- **A pattern whose honest look-alikes share its wording ships at `strict` only** (confidence 0.4). Independent reviews of #29, #250, #252 and #218 each found honest text (bans, advisories, setup guides, conditional wording) flagged at `balanced`, and tightening the regex only moved the problem. Do not add an adversarial eval sample that only `strict` catches: it lowers the permissive and balanced floors. Test those attack shapes in the detector's unit test file, and add only honest samples to the eval set.
- **Re-review the final head after any regex change.** Each fix to #262 opened the next hole (lost attack wording, then a quadratic window, then a padding bypass, then new false positives). Compare against the regex before your change, not only against honest text, and run the reviewer on the head you will merge.
- **Time-budget tests send one trigger phrase then a long whitespace run**, not only repeated fragments. A window that can cross a line break needs a lookahead that cannot rescan the run. Run patterns through their bound matcher when one exists, as the scanner does.
- **The ML held-out set is never trained on** (`ml/data/fresh_attacks.py`, `HOLDOUT_*`). Compare models with `python3 -m ml.train.evaluate_holdout`, which reports false flags beside detection. Never push a retrained model without the maintainer.
- **Keep ML artifacts pinned.** Every model release updates the SHA-256 digests for the ONNX model, tokenizer and label map in `packages/ml/src/constants.ts`. Custom `modelDir` values must supply all three `modelChecksums`. Never bypass integrity errors or reuse a cache without verification.
- **Pin every GitHub Action to a full commit SHA.** Keep the human-readable version comment beside each pin; Dependabot updates the refs. Keep repository SHA pin enforcement enabled; tag-based `uses:` references are not allowed.
- **Release PR checks use exact heads.** `release-pr-checks.yml` dispatches CI and eval for an open release-please PR's full head SHA. Keep the open-PR, base branch, bot identity and exact SHA validation in both workflows; don't replace it with an unqualified branch dispatch.
- **Every detector gets its own test file** when it is written: `src/__tests__/<detector-id>.test.ts`. Run it alone with `soloDetector(id)` from `src/__tests__/helpers/solo-detector.ts` (add the detector to `SOLO_FLAGS`), so a pass proves that detector fired. Cover its payloads, benign near-misses, sanitize output and `withoutDetector(id)`. `hidden-html.test.ts` shows the shape.

## Git and releases

- Branch from `dev`; open PRs against `dev`; squash-merge once the required checks pass and the PR has an approving review. `dev` goes to `main` with a merge commit, not squash or rebase.
- `dev` and `main` enforce their required checks and one approving review, for admins too. You can't approve your own PR, and new commits dismiss an earlier approval. Never bypass these gates.
- Conventional commits: `type(scope): imperative summary`, lowercase, 50 characters or fewer, no period. Reference issues as `Fixes #123` on its own line.
- Do not edit `CHANGELOG.md`: release-please generates it from commit messages.
- Do not publish to npm by hand: merging the release PR publishes through CI.
- `site/api/` is checked in CI (`docs-api`). If it goes stale, apply the diff from the failed job's log rather than regenerating on macOS (output differs from CI).

### Stacking fixes

- Stack ready, independently tested fixes by default. Start each issue on its own branch from `dev` and keep its changes in distinct commits. When two or more fixes are ready to review together, combine their branches on a fresh `fix/<first-issue>-stacked-fixes` branch from current `dev` and open one PR against `dev`.
- List each issue, its changes, and its verification in the stack PR. Use `Fixes #123` on a separate line for each issue the stack fully resolves. Run the combined checks locally and verify the required CI checks and approvals on the exact head to be merged.
- Give a change its own PR when it needs separate review, depends on an unresolved decision, or would make a failing check hard to trace. Link any superseded PRs to the stack PR once it is open.
- Promote `dev` to `main` when the included changes are ready and the release gates pass. A promotion may include any number of PRs, including one. List the included PRs in the promotion body.

## Docs

When a feature or option changes, update `README.md` and the relevant docs in the same PR. Keep eval counts in the README in sync (`npm run check:docs`).

## Skills and tool setup

One copy of each recipe, in `.agents/skills/` (read by Codex and Gemini CLI; Claude Code reaches them through the links below):

- `write-matcher`: write an exact linear-time matcher for a slow detection regex.
- `pattern-red-team`: adversarial review of a pattern, detector, matcher, threshold or eval-floor change. Run it before merging one.
- `refresh-attack-feeds`: refresh the external attack-feed list and find real attacks the scanner misses (about once a quarter).
- `agent-armor-tools` (a plugin folder with two skills): `retrain` retrains the ML classifier, and `version-check` recommends a semver bump before a publish. Its `evals/` holds trigger evals and their results.

Per tool:

- **Codex:** reads this file and `.agents/skills/`. `.codex/agents/pattern-red-team.toml` registers the red-team reviewer for Codex; it points at the shared skill.
- **Gemini CLI:** `GEMINI.md` imports this file; it reads `.agents/skills/`.
- **Claude Code:** `CLAUDE.md` imports this file. Keep personal notes in `CLAUDE.local.md` (gitignored). `.claude/skills/write-matcher` links to the shared skill, and `.claude/agents/pattern-red-team.md` is a thin subagent that points at the shared one.
