# The test gate. CI runs exactly this target.
.PHONY: gate fmt-check vet test build notices notices-check dist budget

gate: fmt-check vet test build notices-check

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

build:
	go build -mod=readonly -o bin/cops ./cmd/cops

# THIRD_PARTY_NOTICES and the licence check, over every module of the tree.
notices:
	go run ./tools/notices

notices-check:
	go mod download all
	go mod verify
	go run ./tools/notices -check

# The release archives and checksums.txt in ./dist, as the release workflow
# makes them: make dist VERSION=v1.2.3 (COMMIT is the commit checked out).
# The same source, Go version, VERSION and COMMIT give the same binary:
# -trimpath drops local paths, -buildid= the build ID, -buildvcs=false the
# state of the checkout.
PLATFORMS := darwin/arm64 darwin/amd64 linux/arm64 linux/amd64 windows/amd64
VERSION ?=
COMMIT ?= $(shell git rev-parse HEAD)
RELEASE_LDFLAGS = -s -w -buildid= -X main.version=$(VERSION) -X main.commit=$(COMMIT)

dist:
	@case "$(VERSION)" in v[0-9]*) ;; *) echo "make dist needs VERSION=vX.Y.Z" >&2; exit 1 ;; esac
	@case "$(COMMIT)" in *[!0-9a-f]* | "") echo "make dist needs COMMIT, a full commit hash" >&2; exit 1 ;; esac
	rm -rf dist && mkdir -p dist
	@for p in $(PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; name=cops_$${os}_$${arch}; \
	  exe=cops; [ $$os = windows ] && exe=cops.exe; \
	  echo "  $$name"; mkdir -p dist/$$name && \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -mod=readonly -trimpath -buildvcs=false \
	    -ldflags "$(RELEASE_LDFLAGS)" -o dist/$$name/$$exe ./cmd/cops && \
	  cp LICENSE README.md THIRD_PARTY_NOTICES dist/$$name/ && \
	  if [ $$os = windows ]; then (cd dist/$$name && zip -qX ../$$name.zip *); \
	  else tar -czf dist/$$name.tar.gz -C dist/$$name .; fi && rm -rf dist/$$name || exit 1; \
	done
	cd dist && { sha256sum cops_* 2>/dev/null || shasum -a 256 cops_*; } > checksums.txt

# The size budget of the release archives (cmd/cops/budget_test.go): the
# archives of every system are built, then held to the bound. The builds are
# slow, so it is not part of make gate; CI runs it on every pull request.
budget:
	$(MAKE) dist VERSION=v0.0.0
	COPS_DIST="$(CURDIR)/dist" go test -count=1 -run '^TestReleaseArchivesStayUnderBudget$$' ./cmd/cops
