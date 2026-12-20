VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null)
LDFLAGS := -s -w \
	-X github.com/vmsilvamolina/federa/internal/version.Version=$(VERSION) \
	-X github.com/vmsilvamolina/federa/internal/version.Commit=$(COMMIT)

.PHONY: build test lint fmt demo demo-gif images e2e clean

build:
	go build -ldflags "$(LDFLAGS)" -o bin/federa ./cmd/federa

test:
	go test ./...

lint:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)
	go vet ./...

fmt:
	gofmt -w .

# Run the cross-cloud demo on the sample snapshot.
demo: build
	bin/federa scan testdata || true
	bin/federa who-can testdata -principal gcp:analytics-admin || true

# Record docs/img/demo.gif (needs vhs).
demo-gif: build
	vhs docs/demo.tape

# Regenerate docs/img (needs dot and mmdc).
images:
	scripts/render-examples.sh

# Policies in a real cluster (needs docker, kind, kubectl, helm).
e2e:
	scripts/e2e-kind.sh
	scripts/e2e-collect.sh
	scripts/e2e-spire.sh

clean:
	rm -rf bin dist
