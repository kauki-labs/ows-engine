# AGENTS.md

Standalone repository for the OWS 1.1.0 governed execution engine (`org-core`), extracted from `Teebor-Choka/skills`.

## Layout

- `organization/skills/workflow/`: Core Python engine (`scripts/org.py`, `interpreter.py`, `org_runtime.py`, `dispatcher.py`, `watchdog.py`, `agent_run.py`, `telemetry.py`, `http_ingress.py`), `bindings/`, `collectors/`, `contracts/`, `schemas/`, and full `tests/`.
- `nix/mk-org-root.nix`: Pure Nix pack compiler exported as `lib.<system>.mkOrgRoot`.
- `flake.nix`: Exports `org-core`, `ows-engine`, `ows-engine-image`, `mkOrgRoot`, and `checks.<system>.ows-engine-tests`.
- `.github/workflows/pr.yaml`: PR verification + required `Merge gate` check.
- `.github/workflows/images.yaml`: Publishes OIDC-attested `ghcr.io/kauki-labs/ows-engine` (`x86_64-linux`).

## Verification

- Full suite + coverage: `nix flake check`
- OCI image build (`x86_64-linux`): `nix build .#packages.x86_64-linux.ows-engine-image --no-link`
- Workflow lint: `actionlint .github/workflows/*.yaml && nix run nixpkgs#zizmor -- --format plain .github/workflows/`
