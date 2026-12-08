//
// Created by Javid Rzayev 12/6/2026
//

package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

func main() {
	interval := flag.Int("i", 5, "interval in seconds")
	flag.Parse()

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("Removing memlock: ", err)
	}

	var objs bpfObjects
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatal("Loading eBPF objects: ", err)
	}
	defer objs.Close()

	fn, err := link.AttachTracing(link.TracingOptions{
		Program: objs.FsyncEnter,
	})
	if err != nil {
		log.Fatalf("FsyncEnter attach failed: %v", err)
	}
	defer fn.Close()
	fmt.Println("Fentry attached to vfs_fsync_range")

	fx, err := link.AttachTracing(link.TracingOptions{
		Program: objs.FsyncExit,
	})
	if err != nil {
		log.Fatalf("FsyncExit attach failed: %v", err)
	}
	defer fx.Close()
	fmt.Println("Fexit attached to vfs_fsync_range")

	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stopper)

	ticker := time.NewTicker(time.Duration(*interval) * time.Second)
	defer ticker.Stop()

	dump := func() {
		hist, err := readHist(objs.ArrayMap)
		if err != nil {
			log.Printf("read: %v", err)
			return
		}
		printHist(hist)
		fmt.Println()
		if err := clearHist(objs.ArrayMap); err != nil {
			log.Printf("clear: %v", err)
		}
	}

	for {
		select {
		case <-ticker.C:
			dump()

		case <-stopper:
			dump()
			fmt.Println("exiting")
			return
		}
	}
}

func readHist(m *ebpf.Map) ([64]uint64, error) {
	var hist [64]uint64
	for i := uint32(0); i < 64; i++ {
		if err := m.Lookup(i, &hist[i]); err != nil {
			return hist, fmt.Errorf("lookup slot %d: %w", i, err)
		}
	}
	return hist, nil
}

func printHist(hist [64]uint64) {
	first, last := -1, -1
	var max, total uint64
	for i, c := range hist {
		if c == 0 {
			continue
		}
		if first == -1 {
			first = i
		}
		last = i
		total += c
		if c > max {
			max = c
		}
	}

	if first == -1 {
		fmt.Println("total: 0")
		return
	}

	fmt.Printf("%10s%10s : count    distribution\n", "usecs", "")
	for i := first; i <= last; i++ {
		var low, high uint64
		if i == 0 {
			low, high = 0, 1
		} else {
			low = uint64(1) << i
			high = (uint64(1) << (i + 1)) - 1
		}
		stars := int(hist[i] * 40 / max)
		fmt.Printf("%10d -> %-6d : %-8d |%-40s|\n",
			low, high, hist[i], strings.Repeat("*", stars))
	}
	fmt.Printf("total: %d\n", total)
}

func clearHist(m *ebpf.Map) error {
	var zero uint64
	for i := uint32(0); i < 64; i++ {
		if err := m.Update(i, zero, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("clear slot %d: %w", i, err)
		}
	}
	return nil
}
