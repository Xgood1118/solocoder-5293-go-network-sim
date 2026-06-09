.PHONY: all build cli wasm test clean run

BINARY_NAME = netsim
WASM_NAME = main.wasm
WEB_DIR = web

all: build

build: cli

cli:
	go build -o $(BINARY_NAME).exe ./cmd/cli

wasm:
	GOOS=js GOARCH=wasm go build -o $(WEB_DIR)/$(WASM_NAME) ./cmd/wasm
	cp $(shell go env GOROOT)/misc/wasm/wasm_exec.js $(WEB_DIR)/

test:
	go test ./... -v

test-short:
	go test ./... -short -v

bench:
	go test ./... -bench=. -benchmem

run: cli
	./$(BINARY_NAME).exe --preset simple --duration 10 --verbose

run-scenario: cli
	./$(BINARY_NAME).exe --scenario scenarios/simple.json --output report.json --verbose

serve: wasm
	cd $(WEB_DIR) && python -m http.server 8080

lint:
	golangci-lint run ./...

fmt:
	gofmt -w .

clean:
	rm -f $(BINARY_NAME).exe
	rm -f $(WEB_DIR)/$(WASM_NAME)
	rm -f $(WEB_DIR)/wasm_exec.js
	rm -f report.json
