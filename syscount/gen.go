package main

//go:generate go tool bpf2go -target amd64 bpf syscount.c -- -I ../common 
