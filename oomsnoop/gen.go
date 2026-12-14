//
// Created by Javid Rzayev 12/14/2026
//

package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -type event -target amd64 bpf oomsnoop.c -- -I ../common
