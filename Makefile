BINARY := opensre
CMD     := ./cmd/opensre
VERSION := 0.1.0

.PHONY: build test lint run audit-demo clean

build:
	go build -ldflags="-X main.version=$(VERSION)" -o $(BINARY) $(CMD)

test:
	go test ./... -race -count=1

lint:
	go vet ./...
	@which golangci-lint > /dev/null 2>&1 && golangci-lint run || echo "golangci-lint not installed, skipping"

run: build
	./$(BINARY) --help

audit-demo: build
	./$(BINARY) audit testdata/go-gin-postgres --verbose

audit-demo-md: build
	./$(BINARY) audit testdata/go-gin-postgres --output report.md
	@echo "Report written to report.md"

clean:
	rm -f $(BINARY) report.md
