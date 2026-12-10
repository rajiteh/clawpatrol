.PHONY: build release dashboard test fmt fmt-check lint go-lint dashboard-lint validate-examples validate-e2e-overlay e2e clean install

build: dashboard
	go build -o clawpatrol ./cmd/clawpatrol

# validate-examples compiles every example/e2e gateway config. These HCLs
# are the source of truth for the Kubernetes ConfigMaps (generated via
# kustomize configMapGenerator), so validating them keeps "what CI checks"
# equal to "what deploys" — not just a standalone sample.
#
# The e2e overlay config is a set of fragments. It is validated as the two
# directories the e2e script loads: base, and base with the secrets check.
E2E_OVERLAY := e2e/kubernetes-wireguard-e2e-overlay
validate-examples: dashboard
	@set -e; bin="$$(mktemp)"; trap 'rm -f "$$bin"' EXIT; \
	go build -o "$$bin" ./cmd/clawpatrol; \
	git ls-files '*.hcl' | grep -E '^(examples|e2e)/' | grep -v '^$(E2E_OVERLAY)/' | while read -r f; do \
		echo "validate $$f"; "$$bin" validate "$$f"; \
	done; \
	$(MAKE) --no-print-directory validate-e2e-overlay BIN="$$bin"; \
	$(MAKE) --no-print-directory validate-e2e-broker BIN="$$bin"

validate-e2e-overlay:
	@set -e; d="$$(mktemp -d)"; \
	trap 'rm -f "$$d"/base/*.hcl "$$d"/secrets/*.hcl "$$d"/secrets/ca.crt; rmdir "$$d"/base "$$d"/secrets "$$d"' EXIT; \
	mkdir "$$d/base" "$$d/secrets"; \
	cp $(E2E_OVERLAY)/gateway.hcl $(E2E_OVERLAY)/profile.hcl "$$d/base/"; \
	cp $(E2E_OVERLAY)/gateway.hcl $(E2E_OVERLAY)/secrets/secrets.hcl "$$d/secrets/"; \
	echo placeholder > "$$d/secrets/ca.crt"; \
	echo "validate $(E2E_OVERLAY) (base)"; "$(BIN)" validate "$$d/base"; \
	echo "validate $(E2E_OVERLAY) (secrets)"; "$(BIN)" validate "$$d/secrets"

# validate-e2e-broker validates the brokered credential checks of the e2e
# overlay: base with broker/broker.hcl in place of profile.hcl.
.PHONY: validate-e2e-broker
validate-e2e-broker:
	@set -e; d="$$(mktemp -d)"; trap 'rm -f "$$d"/*.hcl; rmdir "$$d"' EXIT; \
	cp $(E2E_OVERLAY)/gateway.hcl $(E2E_OVERLAY)/broker/broker.hcl "$$d/"; \
	echo "validate $(E2E_OVERLAY) (broker)"; "$(BIN)" validate "$$d"

# e2e drives the Kubernetes WireGuard enrollment flow against a local kind
# cluster (see e2e/kubernetes-wireguard-e2e.sh for prerequisites + knobs).
e2e:
	./e2e/kubernetes-wireguard-e2e.sh

# release mirrors .github/workflows/release.yml: strip the symbol
# table and DWARF (-s -w) and rewrite source paths (-trimpath). On
# this tree that drops the binary from ~88 MB to ~62 MB without
# changing runtime behaviour. Use this when packaging for users —
# `make build` stays unstripped so panics keep file:line info.
release: dashboard
	go build -ldflags "-s -w" -trimpath -o clawpatrol ./cmd/clawpatrol

dashboard:
	cd dashboard && deno install && deno task build

test:
	go test ./...

# Our tracked Go sources, excluding the vendored upstream copy under
# third_party/ (a verbatim tailscale.com tree that must not be
# reformatted — see third_party/tailscale/PATCH.md).
GO_SRC = $(shell git ls-files '*.go' | grep -v '^third_party/')

fmt:
	gofmt -w $(GO_SRC)
	cd dashboard && deno task format

fmt-check:
	test -z "$$(gofmt -l $(GO_SRC))"
	cd dashboard && deno task format:check

lint: go-lint dashboard-lint

# `go-lint` requires the dashboard bundle so the //go:embed in
# dashboard/embed.go resolves at compile time. Depending on
# `dashboard` here makes a clean checkout work without manual ordering.
go-lint: dashboard
	golangci-lint run --timeout 5m ./...

dashboard-lint:
	cd dashboard && deno task lint

clean:
	rm -f clawpatrol
	rm -rf dashboard/dist dashboard/node_modules

install: build
	install -m 0755 clawpatrol $${PREFIX:-$$HOME/.local/bin}/clawpatrol
