BINARY := vycheck
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
DATE    ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -s -w -X github.com/vyto4ka/vycheck/internal/version.Version=$(VERSION) -X github.com/vyto4ka/vycheck/internal/version.Commit=$(COMMIT) -X github.com/vyto4ka/vycheck/internal/version.Date=$(DATE)

.PHONY: build test lint clean release-local

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/vycheck

test:
	go test ./...
	go test -count=1 -race ./...

lint:
	golangci-lint run ./...
	shellcheck scripts/*.sh

release-local: clean
	mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/vycheck ./cmd/vycheck
	tar -czf dist/vycheck_linux_amd64.tar.gz -C dist vycheck
	rm -f dist/vycheck
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/vycheck ./cmd/vycheck
	tar -czf dist/vycheck_linux_arm64.tar.gz -C dist vycheck
	rm -f dist/vycheck
	cd dist && sha256sum vycheck_linux_*.tar.gz > checksums.txt

clean:
	rm -rf $(BINARY) dist/
