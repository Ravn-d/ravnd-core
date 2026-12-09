# Makefile for Linux Agent

BINARY_NAME=loganalyzer-agent
SRC_DIR=src
BUILD_DIR=build
VERSION=0.1.0
BUILD_TIME=$(shell date -u '+%Y-%m-%d_%H:%M:%S')
COMMIT=$(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")

LDFLAGS=-ldflags "-X main.Version=$(VERSION) -X main.BuildTime=$(BUILD_TIME) -X main.Commit=$(COMMIT)"

.PHONY: all build clean install test lint

all: build

build:
	@echo "Building $(BINARY_NAME) v$(VERSION)..."
	@mkdir -p $(BUILD_DIR)
	go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) $(SRC_DIR)/main.go $(SRC_DIR)/daemon.go

clean:
	@echo "Cleaning build artifacts..."
	rm -rf $(BUILD_DIR)
	go clean

install: build
	@echo "Installing $(BINARY_NAME)..."
	bash install.sh

test:
	@echo "Running tests..."
	go test -v ./$(SRC_DIR)/...

lint:
	@echo "Running linters..."
	go fmt ./$(SRC_DIR)/...
	go vet ./$(SRC_DIR)/...

dev: build
	@echo "Running in development mode..."
	./$(BUILD_DIR)/$(BINARY_NAME) -config=./config/agent.yaml
