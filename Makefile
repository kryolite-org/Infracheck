.PHONY: all build clean test lint vet fmt run cross-build docker help

APP := infracheck
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.1.0")
BUILD_DATE := $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -ldflags="-X main.version=$(VERSION) -X main.buildDate=$(BUILD_DATE)"
GOFLAGS := -trimpath

all: fmt vet test build

build:
	go build $(GOFLAGS) $(LDFLAGS) -o $(APP) .

cross-build:
	GOOS=linux   GOARCH=amd64 go build $(GOFLAGS) $(LDFLAGS) -o build/$(APP)-linux-amd64 .
	GOOS=linux   GOARCH=arm64 go build $(GOFLAGS) $(LDFLAGS) -o build/$(APP)-linux-arm64 .
	GOOS=darwin  GOARCH=amd64 go build $(GOFLAGS) $(LDFLAGS) -o build/$(APP)-darwin-amd64 .
	GOOS=darwin  GOARCH=arm64 go build $(GOFLAGS) $(LDFLAGS) -o build/$(APP)-darwin-arm64 .
	GOOS=windows GOARCH=amd64 go build $(GOFLAGS) $(LDFLAGS) -o build/$(APP)-windows-amd64.exe .
	@cd build && \
		sha256sum $(APP)-* > checksums.txt && \
		echo "Build complete. Checksums generated."

clean:
	rm -f $(APP)
	rm -rf build/
	go clean -cache

test:
	go test -v -count=1 -cover -coverprofile=coverage.out ./...
	@go tool cover -func=coverage.out | grep total | awk '{print "Total coverage: " $$3}'

test-race:
	go test -race -count=1 ./...

coverage:
	go test -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html

lint:
	golangci-lint run ./... 2>/dev/null || echo "golangci-lint not installed, skipping"

vet:
	go vet ./...

fmt:
	go fmt ./...

run:
	go run $(GOFLAGS) $(LDFLAGS) . $(ARGS)

docker:
	docker build -t $(APP):$(VERSION) .

docker-scan:
	docker build -t $(APP):scan --target=scan .

help:
	@echo "InfraCheck Makefile"
	@echo ""
	@echo "Usage:"
	@echo "  make build       Build binary for current platform"
	@echo "  make cross-build Build for all platforms"
	@echo "  make test        Run all tests with coverage"
	@echo "  make clean       Clean build artifacts"
	@echo "  make fmt         Format source code"
	@echo "  make vet         Run go vet"
	@echo "  make lint        Run golangci-lint"
	@echo "  make docker      Build Docker image"
	@echo "  make run ARGS='audit .'  Run with arguments"
