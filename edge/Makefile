# Build the XDP object on the target host (needs clang + libbpf-dev).
# Not run in the sandbox — no clang there; see edge/README.md.
BPF_CLANG ?= clang
xdp_osprey.o: bpf/xdp_osprey.c
	$(BPF_CLANG) -O2 -g -target bpf -c bpf/xdp_osprey.c -o xdp_osprey.o
clean:
	rm -f xdp_osprey.o
.PHONY: clean
