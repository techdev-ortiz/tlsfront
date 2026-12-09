# Compilación cruzada de dfserver y dfclient (solo biblioteca estándar).
VERSION ?= 0.2.0
DIST    := dist
LDFLAGS := -s -w -X main.version=$(VERSION)
BUILDFLAGS := -trimpath
SERVER := ./cmd/dfserver
CLIENT := ./cmd/dfclient

.PHONY: all build server client test vet fmt clean sha256

all: test build

build: server client

server:
	@mkdir -p $(DIST)
	GOOS=linux  GOARCH=amd64 go build $(BUILDFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/dfserver-linux-amd64        $(SERVER)
	GOOS=linux  GOARCH=arm64 go build $(BUILDFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/dfserver-linux-arm64        $(SERVER)

client:
	@mkdir -p $(DIST)
	GOOS=linux   GOARCH=arm64 go build $(BUILDFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/dfclient-linux-arm64       $(CLIENT)
	GOOS=linux   GOARCH=arm   GOARM=7 go build $(BUILDFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/dfclient-linux-armv7 $(CLIENT)
	GOOS=linux   GOARCH=amd64 go build $(BUILDFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/dfclient-linux-amd64       $(CLIENT)
	GOOS=windows GOARCH=amd64 go build $(BUILDFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/dfclient-windows-amd64.exe $(CLIENT)

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

sha256:
	@cd $(DIST) && sha256sum * | tee SHA256SUMS

clean:
	rm -rf $(DIST)
