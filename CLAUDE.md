# CLAUDE.md

Developer guide for AI-assisted work on this repository. How to *use* the tool (protocol,
safety rules, credentials) is in the skill's own `SKILL.md`; this file is about changing it.

## Project overview

The source of the `checkmarx-one-multi-tool` Claude Skill: a Python command-line tool that
manages Checkmarx One tenants, plus the instructions that tell Claude how to drive it. A
clone of this repository is a working install.

## Repository layout

```
.claude/skills/checkmarx-one-multi-tool/  — the skill, and nearly all of the code
  SKILL.md          — what Claude reads when the skill runs; its frontmatter repeats VERSION
  run.py            — launcher; finds the scripts relative to itself
  scripts/          — the engine; multitool.py is the CLI, publish_skill.py releases
  references/       — API, CLI and MCP notes; extending.md has the module pattern
  spec/             — bundled OpenAPI document, checked by validate_spec.py
  example.env       — the variables the tool reads
scripts/            — package_skill.py, which zips the skill for upload surfaces
.github/workflows/  — release-skill.yml, which builds the .skill when a v* tag is pushed
```

## Running locally

```bash
python -m venv .venv
.venv/bin/pip install -r .claude/skills/checkmarx-one-multi-tool/requirements.txt
.venv/bin/python .claude/skills/checkmarx-one-multi-tool/run.py --help
```

There is no test suite. Commands act on a live tenant with an admin key, so check a change
with `--dry-run`. This check needs no tenant:

```bash
cd .claude/skills/checkmarx-one-multi-tool
python validate_spec.py --spec spec/cxone_openapi.json --strict
```

## Architecture

`run.py` starts `scripts/multitool.py`, which sends each verb to its module.
`scripts/cxone/` holds credentials, authentication and the API client; `scripts/ops/` holds
scanning, triage and the activity agent's planning. The agent (`agent run`) can run in a
container built from the skill's `Dockerfile`, with its state on the `/state` volume.

## Key conventions

- **Bump the version with every change to the skill**, in `VERSION` and in the
  `metadata.version` of `SKILL.md`. Publishing stops if they differ, because `SKILL.md` is
  the version the skill advertises. Read the current number first; don't copy one from an
  example.
- **Credentials never live in the skill folder.** That folder is shared between sessions, so
  a stale file there could point the tool at the wrong tenant. The tool refuses to read or
  write credentials there; `CXONE_ENV_FILE` names the project's own file.
- **An endpoint must be in the bundled spec.** `validate_spec.py --strict` runs before each
  publish and refuses code that calls an endpoint the spec doesn't have.

## Common tasks

### Publish a change

`python .claude/skills/checkmarx-one-multi-tool/scripts/publish_skill.py "what changed"`
branches, opens a pull request, merges it and pushes the `v<version>` tag, so run it only
when the user asks for a release. If the change was merged another way, `--tag-only` tags
the merged version.

### Add a capability

Follow `.claude/skills/checkmarx-one-multi-tool/references/extending.md`.

## Environment variables

`.claude/skills/checkmarx-one-multi-tool/example.env` lists them, each with a comment.
`CXONE_IDENTITIES_JSON` and `CXONE_RELAUNCHED` are set by the tool itself, never by hand.

## Deployment

Not deployed. Users run it from a clone, or import the `.skill` file that
`release-skill.yml` attaches to each GitHub Release. There is no compose file or service, so
the `rw-coding-compliance` standard's `setup.sh` and `deploy.sh` rules don't apply.
