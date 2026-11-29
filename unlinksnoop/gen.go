//
// Created by Javid Rzayev 11/29/2026
//

package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -type event -target amd64 bpf unlinksnoop.c -- -I ../common
