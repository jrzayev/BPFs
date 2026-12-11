GOARCH ?= amd64

GO_TOOLS   := $(patsubst %/go.mod,%,$(wildcard */go.mod))
MAKE_TOOLS := $(patsubst %/Makefile,%,$(wildcard */Makefile))
T          := $(patsubst %/,%,$(TOOL))

.PHONY: help new build build-all tidy fmt vet vmlinux prepush clean

help:
	@echo "make new TOOL=<name>     scaffold a new Go/bpf2go tool"
	@echo "make build TOOL=<name>   build one tool (Go or libbpf make)"
	@echo "make build-all           build every Go and libbpf tool, list failures"
	@echo "make tidy                go mod tidy in every Go tool"
	@echo "make fmt                 gofmt every Go tool"
	@echo "make vet                 go generate + go vet in every Go tool"
	@echo "make vmlinux             regenerate common/vmlinux.h from the running kernel (Linux)"
	@echo "make prepush             tidy + vet + clean, run before git push"
	@echo "make clean               remove binaries, eBPF objects, generated *_bpfel.go/*_bpfeb.go and run gofmt"
	@echo ""
	@echo "GOARCH defaults to amd64, override with GOARCH=arm64"

new:
	@if [ -z "$(T)" ]; then echo "Usage: make new TOOL=<name>"; exit 1; fi
	@if [ -d "$(T)" ]; then echo "Error: directory '$(T)' already exists."; exit 1; fi
	@mkdir "$(T)"
	@DATE=$$(date +"%-m/%-d/%Y"); \
	for FILE in "$(T)/$(T).c" "$(T)/gen.go" "$(T)/main.go"; do \
		printf '//\n// Created by Javid Rzayev %s\n//\n\n' "$$DATE" > "$$FILE"; \
	done
	@cd "$(T)" && \
		go mod init "github.com/jrzayev/BPFs/$(T)" && \
		go get github.com/cilium/ebpf && \
		go install github.com/cilium/ebpf/cmd/bpf2go@latest

build:
	@if [ -z "$(T)" ]; then echo "Usage: make build TOOL=<name>"; exit 1; fi
	@if [ ! -d "$(T)" ]; then echo "Error: no tool named '$(T)'"; exit 1; fi
	@if [ -f "$(T)/go.mod" ]; then \
		cd "$(T)" && go mod tidy && go generate ./... && GOOS=linux GOARCH=$(GOARCH) go build -o "$(T)" && \
		echo "built $(T)/$(T)"; \
	elif [ -f "$(T)/Makefile" ]; then \
		$(MAKE) --no-print-directory -C "$(T)"; \
	elif ls "$(T)"/*.py >/dev/null 2>&1; then \
		echo "$(T) is a BCC tool, nothing to build. Run it with: cd $(T) && sudo ./$(T).py"; \
	else \
		echo "$(T) has no build target here, see $(T)/README.md"; \
	fi

build-all:
	@failed=""; \
	for t in $(GO_TOOLS) $(MAKE_TOOLS); do \
		echo "==> $$t"; \
		$(MAKE) --no-print-directory build TOOL=$$t || failed="$$failed $$t"; \
	done; \
	if [ -n "$$failed" ]; then echo "Failed:$$failed"; exit 1; fi; \
	echo "All tools built"

tidy:
	@failed=""; \
	for t in $(GO_TOOLS); do \
		echo "==> $$t"; \
		(cd $$t && go mod tidy) || failed="$$failed $$t"; \
	done; \
	if [ -n "$$failed" ]; then echo "Failed:$$failed"; exit 1; fi

fmt:
	@gofmt -w -s .

vet:
	@failed=""; \
	for t in $(GO_TOOLS); do \
		echo "==> $$t"; \
		(cd $$t && go generate ./... && GOOS=linux GOARCH=$(GOARCH) go vet ./...) || failed="$$failed $$t"; \
	done; \
	if [ -n "$$failed" ]; then echo "Failed:$$failed"; exit 1; fi

vmlinux:
	@if [ ! -f /sys/kernel/btf/vmlinux ]; then echo "Error: /sys/kernel/btf/vmlinux not found, needs a Linux kernel with BTF"; exit 1; fi
	@bpftool btf dump file /sys/kernel/btf/vmlinux format c > common/vmlinux.h.tmp \
		|| { rm -f common/vmlinux.h.tmp; exit 1; }
	@mv common/vmlinux.h.tmp common/vmlinux.h
	@echo "common/vmlinux.h regenerated"

prepush:
	@$(MAKE) --no-print-directory tidy
	@vet_ok=1; \
	$(MAKE) --no-print-directory vet || vet_ok=0; \
	$(MAKE) --no-print-directory clean; \
	git status --short || true; \
	if [ $$vet_ok -eq 0 ]; then echo "prepush: vet reported problems, see above"; exit 1; fi; \
	echo "prepush: all good"

clean:
	@find ./ -name .git -prune -o -type f -exec file -F '|' {} + \
	| awk -F'|' '/Mach-O 64-bit executable arm64/ || /ELF 64-bit LSB (pie )?executable/ || /ELF 64-bit [LM]SB relocatable, eBPF/ { print $$1 }' \
	| while IFS= read -r f; do \
		echo "clean: removing binary $$f"; \
		rm -f "$$f"; \
	done
	@find ./ -name .git -prune -o -type f \( -name '*_bpfel.go' -o -name '*_bpfeb.go' \) -print \
	| while IFS= read -r f; do \
		echo "clean: removing generated $$f"; \
		rm -f "$$f"; \
	done
	@gofmt -w -s .
