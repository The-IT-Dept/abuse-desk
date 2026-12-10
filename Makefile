VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet run clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o abuse-desk ./cmd/abuse-desk

test:
	go test ./...

vet:
	go vet ./...

run: build
	./abuse-desk serve

clean:
	rm -f abuse-desk
	rm -f *.db *.db-wal *.db-shm
	rm -rf data
