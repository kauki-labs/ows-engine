# ows-engine

Standalone Open Workflow Specification (OWS 1.1.0) governed execution engine, dispatcher, pack compiler (`mkOrgRoot`), and reproducible Nix OCI runtime extracted from `org-core`.

## Flake outputs

| Output | Purpose |
|---|---|
| `packages.<system>.ows-engine` (`default`, `org-core`) | Exposes `ows-engine`, `org`, and `org-memory` CLIs plus `share/org-core/` |
| `packages.x86_64-linux.ows-engine-image` | Non-root (`uid 65532`), read-only-rootfs Nix layered OCI image (`ghcr.io/kauki-labs/ows-engine`) |
| `lib.<system>.mkOrgRoot` | Pure Nix pack assembler producing deterministic `org-root` derivations and `org.lock.json` |
| `checks.<system>.ows-engine-tests` | Full `pytest` + `pytest-cov` suite (interpreter, runtime, dispatcher, watchdog, purity, vendored OWS parity) |

## Usage

```bash
# Run the full test and coverage suite
nix flake check

# Build the CLI package
nix build .#ows-engine

# Build the x86_64-linux OCI container image
nix build .#packages.x86_64-linux.ows-engine-image
```
