//
// Created by Javid Rzayev 12/18/2026
//

package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf/link"
)

func main() {
	cwnd := flag.Uint("cwnd", 2, "fixed congestion window, in packets")
	flag.Parse()

	spec, err := loadBpf()
	if err != nil {
		log.Fatalf("spec: %v", err)
	}
	if err := spec.Variables["cwnd"].Set(uint32(*cwnd)); err != nil {
		log.Fatalf("set cwnd: %v", err)
	}

	var objs bpfObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		log.Fatalf("load: %v", err)
	}
	defer objs.Close()

	l, err := link.AttachStructOps(link.StructOpsOptions{Map: objs.Fixed})
	if err != nil {
		log.Fatalf("attach: %v", err)
	}
	defer l.Close()

	fmt.Printf("bpf_fixed registered, cwnd = %d\n", *cwnd)
	fmt.Println("switch back to cubic before Ctrl+C")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
}
