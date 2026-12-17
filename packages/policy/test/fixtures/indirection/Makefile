SCHEMA_CMD := npx drizzle-kit
VERSION := $(shell git describe --tags)

.PHONY: all build push clean

all: build

build:
	@echo building $(VERSION)
	$(MAKE) push

push:
	$(SCHEMA_CMD) push

clean:
	-rm -rf dist

dryrun:
	+echo always
	echo only-when-not-dry
