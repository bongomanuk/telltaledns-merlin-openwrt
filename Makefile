.PHONY: check fmt clippy test deny build bench-smoke bench-full bench-transports bench-dnssec image image-all bench-proto udp-scaling fuzz gate-for gate-t0 gate-fast gate-full-script gate-release-script

check: fmt clippy test deny

# REQ: DOC-006 (ADR-314) — which checks a change needs, and the cheap ones first. None of
# these is the full gate: that is `make check` plus every extra CI step (bench/README.md), and it runs
# on the integration tree before anything is pushed to main, and before a release. A round of work runs
# what gate-for requires (ADR-315).
# See tools/gate/map.toml and CONTRIBUTING.md.
#   make gate-for                      what the diff against origin/main needs, and why (ARGS="--json", "--emit-script", "--committed", "--base REF")
#   make gate-t0                       seconds, no compile: fmt, lock file, the map's tests, generated files, docs index, site, trace
#   make gate-fast                     gate-t0, clippy for the workspace, the UI's i18n check, the source-scan guards.
#                                      It COMPILES: run it on a build machine, not a laptop. Both fail safe (no python 3.11,
#                                      no steps, a skipped step: non-zero; GATE_ALLOW_SKIP=1 accepts a skip for one run).
#   make gate-full-script              prints the shell script of the full gate, for a build machine's runner
#                                      (also with no diff). A tree without .git: GATE_ALLOW_NO_GIT=1 accepts
#                                      the checks it cannot run, for a gate that is not a release's.
#   make gate-release-script           the same for the gate before a release: no variable accepts a skip
# A script the planner writes is piped into bash. When it dies before it can write one (a syntax error or a
# conflict marker, an old or missing python3, an empty file) an empty pipe would be green, so the recipe
# takes only a script with its last line as made, and ends anything else with `exit <status>`.
emit_script = @out=$$(python3 -I tools/gate/gate_for.py $(1) --emit-script); rc=$$?; printf '%s\n' "$$out"; \
	case "$$out" in *'exit $$overall') ;; *) [ "$$rc" -ne 0 ] || rc=2 ;; esac; \
	[ "$$rc" -eq 0 ] || { echo "gate-for: no gate script could be made: nothing was checked" >&2; printf 'exit %s\n' "$$rc"; exit "$$rc"; }

# `@`: what gate-for prints is kept (`ARGS=--json > plan.json`), so the recipe line stays out of it.
gate-for:
ifneq ($(filter --emit-script,$(ARGS)),)
	$(call emit_script,$(filter-out --emit-script,$(ARGS)))
else
	@python3 -I tools/gate/gate_for.py $(ARGS) || { rc=$$?; [ -t 1 ] || printf '\nexit %s\n' "$$rc"; exit "$$rc"; }
endif

gate-t0:
	bash tools/gate/gate-fast.sh t0

gate-fast:
	bash tools/gate/gate-fast.sh fast

# What these print is piped into bash or saved as a script (and `gate-for`'s as JSON). A caller that is
# itself make adds "Entering directory" lines: it passes -s --no-print-directory (make 4.3 cannot turn them
# off from in here).
gate-full-script:
	$(call emit_script,--full)

gate-release-script:
	$(call emit_script,--release)

fmt:
	cargo fmt --all --check

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace

deny:
	cargo deny check

build:
	cargo build --release -p telltale

# REQ: NFR-001 — quick benchmark gate run before finishing hot-path tasks (AGENTS.md rule 4).
bench-smoke:
	./bench/run.sh smoke

# Nightly / release set: every corpus with inputs present, 3 runs, 25-50-75% load points.
bench-full:
	./bench/run.sh full

# T9.13 — cache hits over UDP, TCP, DoT, and DoH (DoH needs h2load).
bench-transports:
	./bench/run.sh transports

# REQ: NFR-001, DNS-011 — DNSSEC validated misses over the offline signed test root, with a delay
# per upstream question (bench/README.md).
bench-dnssec:
	./bench/run.sh dnssec

# REQ: OPS-001 — host-arch image, then the hardened smoke test (read-only, caps dropped, non-root).
image:
	docker buildx build --load -t telltale:dev .
	deploy/image/smoke.sh telltale:dev

# All three platforms into an OCI tarball, then the 16.50 MiB-per-arch size gate.
image-all:
	docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 --output type=oci,dest=target/telltale-oci.tar .
	python3 deploy/image/size.py --oci target/telltale-oci.tar

# Wire-layer micro-benchmarks (criterion).
bench-proto:
	cargo bench -p telltale-proto --bench hot_path

# T1.2 AC: UDP worker scaling (≥ 3.2× at 4 workers vs 1). Args: per-query work µs, seconds.
udp-scaling:
	cargo run --release -p telltale-net --example udp_scaling -- 20 3

# REQ: NFR-004 — fuzz every target for FUZZ_SECS seconds (needs nightly + cargo-fuzz).
FUZZ_SECS ?= 600
fuzz:
	cd fuzz && for t in parse_query parse_response differential parse_list; do \
		cargo +nightly fuzz run $$t -- -max_total_time=$(FUZZ_SECS) -max_len=1500 || exit 1; \
	done
