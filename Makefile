# Rootless podman and Docker Desktop on Windows map uids themselves.
CONTAINER ?= docker
ANALYZERS_IMAGE = c-bug-harness-analyzers
ifeq ($(CONTAINER),podman)
    RUN_AS = --userns=keep-id
else ifeq ($(OS),Windows_NT)
    RUN_AS =
else
    RUN_AS = --user $(shell id -u):$(shell id -g)
endif

.PHONY: test lint analyzers-image docker-analyzers

test:
	python -m pytest -q

lint:
	ruff check .
	shellcheck analyzers/*.sh scripts/*.sh

analyzers-image:
	$(CONTAINER) build -f analyzers/Dockerfile -t $(ANALYZERS_IMAGE) .

docker-analyzers: analyzers-image
	MSYS_NO_PATHCONV=1 $(CONTAINER) run --rm $(RUN_AS) -v "$(CURDIR):/src" $(ANALYZERS_IMAGE) ./analyzers/test.sh
