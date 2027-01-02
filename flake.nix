{
  description = "Open Workflow Specification (OWS 1.1.0) governed execution engine, dispatcher, and OCI runtime — github.com/kauki-labs/ows-engine";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    # Used strictly by the verification check to enforce byte-for-byte parity with upstream
    # vendored OWS validators and harness policy loader (zero runtime dependency).
    skills-public = {
      url = "git+https://github.com/Teebor-Choka/skills.git?ref=main";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
      skills-public,
    }:
    flake-utils.lib.eachSystem [ "aarch64-darwin" "aarch64-linux" "x86_64-linux" ] (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        python = pkgs.python313;
        pyYaml = python.withPackages (ps: [ ps.pyyaml ]);
        pyTest = python.withPackages (ps: [
          ps.pytest
          ps.pytest-cov
          ps.pytest-xdist
          ps.pyyaml
          ps.jsonschema
        ]);

        # Execution core package: exposes `org`, `ows-engine`, and `org-memory` on PATH and keeps
        # share/org-core unpatched so CLI and Nix `mkOrgRoot` share identical engine/collector bytes.
        orgCore = pkgs.runCommand "org-core" { } ''
          mkdir -p $out/share $out/bin
          cp -r ${self}/organization $out/share/org-core
          chmod -R u+w $out/share/org-core
          rm -rf $out/share/org-core/skills/workflow/tests
          cat > $out/bin/org <<'EOF'
          #!${pkgs.runtimeShell}
          exec ${pyYaml}/bin/python3 "${placeholder "out"}/share/org-core/skills/workflow/scripts/org.py" "$@"
          EOF
          cat > $out/bin/ows-engine <<'EOF'
          #!${pkgs.runtimeShell}
          exec ${pyYaml}/bin/python3 "${placeholder "out"}/share/org-core/skills/workflow/scripts/org.py" "$@"
          EOF
          cat > $out/bin/org-memory <<'EOF'
          #!${pkgs.runtimeShell}
          exec ${pyYaml}/bin/python3 "${placeholder "out"}/share/org-core/skills/workflow/bin/org-memory" "$@"
          EOF
          cat > $out/bin/ows-watchdog <<'EOF'
          #!${pkgs.runtimeShell}
          exec ${pyYaml}/bin/python3 "${placeholder "out"}/share/org-core/skills/workflow/scripts/watchdog.py" "$@"
          EOF
          chmod 0755 $out/bin/org $out/bin/ows-engine $out/bin/org-memory $out/bin/ows-watchdog
        '';

        mkOrgRoot = import ./nix/mk-org-root.nix {
          inherit pkgs orgCore;
          py = pyYaml;
        };

        owsEngineImage = pkgs.dockerTools.buildLayeredImage {
          name = "ows-engine";
          tag = "latest";
          contents = [
            orgCore
            pyYaml
            pkgs.git
            pkgs.openssh
            pkgs.cacert
            pkgs.coreutils
            pkgs.bashInteractive
          ];
          extraCommands = ''
            mkdir -p tmp var/lib/ows-engine usr/bin bin etc/ssl/certs
            chmod 1777 tmp
            ln -sf ${pkgs.coreutils}/bin/env usr/bin/env
            ln -sf ${pkgs.openssh}/bin/ssh-keygen usr/bin/ssh-keygen
            ln -sf ${pkgs.bashInteractive}/bin/bash bin/sh
            ln -sf ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt etc/ssl/certs/ca-bundle.crt
          '';
          config = {
            Entrypoint = [ "${orgCore}/bin/ows-engine" ];
            Cmd = [ "serve" ];
            User = "65532:65532";
            WorkingDir = "/var/lib/ows-engine";
            Env = [
              "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
              "HOME=/tmp"
              "PYTHONUNBUFFERED=1"
              "PATH=${orgCore}/bin:${pyYaml}/bin:${pkgs.git}/bin:${pkgs.openssh}/bin:${pkgs.coreutils}/bin:${pkgs.bashInteractive}/bin"
            ];
          };
        };
      in
      {
        formatter = pkgs.nixfmt;

        lib = {
          inherit mkOrgRoot;
        };

        packages = {
          default = orgCore;
          org-core = orgCore;
          ows-engine = orgCore;
          ows-engine-image = owsEngineImage;
        };

        checks = {
          ows-engine-tests =
            pkgs.runCommand "ows-engine-tests"
              {
                nativeBuildInputs = [
                  pyTest
                  pkgs.git
                  pkgs.openssh
                  pkgs.openssl
                  pkgs.coreutils
                ];
              }
              ''
                export HOME=$TMPDIR
                export SKILLS_PUBLIC=$TMPDIR/skills-public
                mkdir -p $SKILLS_PUBLIC/engineering/tools $SKILLS_PUBLIC/ai/harness/skills
                cp -r ${skills-public}/engineering/tools/ows $SKILLS_PUBLIC/engineering/tools/ows
                cp -r ${skills-public}/ai/harness/skills/policy $SKILLS_PUBLIC/ai/harness/skills/policy

                mkdir -p src
                cp ${self}/flake.nix src/flake.nix
                cp -r ${self}/nix src/nix
                cp -r ${self}/organization src/organization
                chmod -R u+w src
                patchShebangs src

                cd src/organization/skills/workflow
                python3 -m pytest tests \
                  -n auto --dist worksteal \
                  --cov=scripts --cov=bindings --cov=collectors \
                  --cov-report=term-missing:skip-covered \
                  --cov-fail-under=85 \
                  -q -p no:cacheprovider
                touch $out
              '';

          cli-smoke =
            pkgs.runCommand "ows-engine-cli-smoke"
              {
                nativeBuildInputs = [ orgCore ];
              }
              ''
                ows-engine --help > /dev/null
                org --help > /dev/null
                org-memory --help > /dev/null
                ows-watchdog --help > /dev/null
                touch $out
              '';
        }
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          oci-image = owsEngineImage;
          oci-layout-check =
            pkgs.runCommand "ows-engine-oci-layout-check"
              {
                nativeBuildInputs = [ pyYaml ];
              }
              ''
                python3 - "${owsEngineImage}" <<'PY'
                import sys, tarfile
                image_tar = sys.argv[1]
                entries = set()
                with tarfile.open(image_tar, "r:*") as outer:
                    for m in outer.getmembers():
                        if m.name.endswith(".tar") and m.isfile():
                            f = outer.extractfile(m)
                            if f is None:
                                continue
                            with tarfile.open(fileobj=f, mode="r:*") as layer:
                                for lm in layer.getmembers():
                                    entries.add(lm.name.lstrip("./"))
                for req in ("usr/bin/env", "usr/bin/ssh-keygen", "bin/sh", "etc/ssl/certs/ca-bundle.crt"):
                    assert req in entries, f"missing {req} in OCI image layers"
                print("ok: OCI image contains usr/bin/env, usr/bin/ssh-keygen, bin/sh, etc/ssl/certs/ca-bundle.crt")
                PY
                touch $out
              '';
        };

        devShells.default = pkgs.mkShell {
          nativeBuildInputs = with pkgs; [
            pyTest
            git
            openssh
            jq
            actionlint
            zizmor
            nixfmt
          ];
        };
      }
    );
}
