//
// Created by Javid Rzayev 12/12/2026
//

package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cflags "-mcpu=v3" -target amd64 bpf forktree.c -- -I ../common
