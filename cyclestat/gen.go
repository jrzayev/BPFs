//
// Created by Javid Rzayev 12/8/2026
//

package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 -type key_t -type val_t bpf cyclestat.c -- -I ../common
