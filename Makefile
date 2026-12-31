#
# Copyright 2022 The Sigstore Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

.PHONY: all timestamp-server test lint gosec ko-local up clean help

all: timestamp-server

GIT_VERSION ?= $(shell git describe --tags --always --dirty)
GIT_HASH ?= $(shell git rev-parse HEAD)

ZIZMOR ?= $(shell grep FROM Dockerfile.zizmor | cut -d' ' -f 2)

ko-local: ## Build container images locally using ko
	KO_DOCKER_REPO=ko.local \
	ko publish --base-import-paths \
		--tags $(GIT_VERSION) --tags $(GIT_HASH) --image-refs timestampServerImagerefs \
		github.com/sigstore/timestamp-authority/v3/cmd/timestamp-server

lint: ## Go linting
	docker run -t --rm -v $(PWD):/app -w /app \
		--user $(shell id -u):$(shell id -g) \
		-v $(shell go env GOCACHE):/.cache/go-build -e GOCACHE=/.cache/go-build \
		-v $(shell go env GOMODCACHE):/go/pkg/mod -e GOMODCACHE=/go/pkg/mod \
		-v ~/.cache/golangci-lint:/.cache/golangci-lint -e GOLANGCI_LINT_CACHE=/.cache/golangci-lint \
		$(shell awk -F '[ @]' '/FROM golangci\/golangci-lint/{print $$2; exit}' Dockerfile.golangci-lint) golangci-lint run -v ./...
	docker run -t --rm -v $(PWD):/source $(ZIZMOR) /source

gosec: ## Run gosec
	$(GOBIN)/gosec ./...

timestamp-server: ## Build the TSA server
	CGO_ENABLED=0 go build -trimpath -ldflags=-buildid= -o bin/timestamp-server ./cmd/timestamp-server

test: ## Run tests
	go test ./...

clean: ## Clean all builds
	rm -rf dist
	rm -rf bin/timestamp-server

up: ## Run the TSA with Docker Compose
	docker compose -f docker-compose.yml up --build

##################
# help
##################

help: ## Display help
	@awk -F ':|##' \
		'/^[^\t].+?:.*?##/ {\
			printf "\033[36m%-30s\033[0m %s\n", $$1, $$NF \
		}' $(MAKEFILE_LIST) | sort
