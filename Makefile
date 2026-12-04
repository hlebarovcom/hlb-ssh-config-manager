VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
FUZZTIME ?= 60s
GOBIN := $(shell go env GOPATH)/bin

.PHONY: build test lint check fuzz app release sbom clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o sshcm ./cmd/sshcm

test:
	go test -race ./...

lint:
	gofmt -l . | (! grep .)
	go vet ./...
	$(GOBIN)/staticcheck ./...
	$(GOBIN)/gosec -quiet ./...
	$(GOBIN)/govulncheck ./...
	./scripts/check-invisible.sh

check: lint test

fuzz:
	go test ./internal/config -run x -fuzz FuzzRoundTrip -fuzztime $(FUZZTIME)
	go test ./internal/config -run x -fuzz FuzzNoInjection -fuzztime $(FUZZTIME)

app:
	./scripts/build-app.sh

# Reproducible CLI binaries for both architectures, with checksums.
release:
	rm -rf dist/cli && mkdir -p dist/cli
	for arch in arm64 amd64; do \
		CGO_ENABLED=0 GOOS=darwin GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/cli/sshcm-darwin-$$arch ./cmd/sshcm; \
	done
	cd dist/cli && shasum -a 256 sshcm-* > SHA256SUMS
	$(MAKE) sbom

# Module list embedded in the binary (go version -m) as a plain SBOM.
sbom:
	go version -m dist/cli/sshcm-darwin-arm64 > dist/cli/sbom.txt

clean:
	rm -rf dist sshcm
