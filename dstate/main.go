//
// Created by Javid Rzayev 12/15/2026
//

package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

var interval = flag.Int("i", 5, "Refresh interval in seconds (0 = once)")

func readStats(it *link.Iter) error {
	reader, err := it.Open()
	if err != nil {
		return fmt.Errorf("Opening iterator: %w", err)
	}
	defer reader.Close()

	data, err := io.ReadAll(reader)
	if err != nil {
		return fmt.Errorf("Reading iterator: %w", err)
	}

	fmt.Print(string(data))

	return nil
}

func main() {
	flag.Parse()

	if *interval < 0 {
		log.Fatal("Interval cannot be negative")
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("RemoveMemlock failed: ", err)
	}

	var objs bpfObjects
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatal("Loading eBPF objects failed: ", err)
	}
	defer objs.Close()

	it, err := link.AttachIter(link.IterOptions{
		Program: objs.Dump,
	})
	if err != nil {
		log.Fatal("AttachIter failed: ", err)
	}
	defer it.Close()

	if *interval == 0 {
		if err := readStats(it); err != nil {
			log.Fatal(err)
		}
		return
	}

	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stopper)

	ticker := time.NewTicker(time.Duration(*interval) * time.Second)
	defer ticker.Stop()

	if err := readStats(it); err != nil {
		log.Fatal(err)
	}

	for {
		select {
		case <-ticker.C:
			if err := readStats(it); err != nil {
				log.Println("Read failed:", err)
			}

		case <-stopper:
			log.Println("Stopping...")
			return
		}
	}
}
