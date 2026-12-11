//
// Created by Javid Rzayev 12/11/2026
//

package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

var (
	interval = flag.Int("i", 5, "Refresh interval in seconds")
	topN     = flag.Int("n", 20, "Number of top processes to display")
)

type valT struct {
	Faults uint64
	Writes uint64
	Comm   [16]byte
}

type processStats struct {
	PID    uint32
	Comm   string
	Faults uint64
	Writes uint64
}

func main() {
	flag.Parse()

	if *interval <= 0 {
		log.Fatal("Interval must be greater than zero")
	}

	if *topN <= 0 {
		log.Fatal("Top-N must be greater than zero")
	}

	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stopper)

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("Removing memlock failed: ", err)
	}

	var objs bpfObjects

	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatal("Loading eBPF objects failed: ", err)
	}
	defer objs.Close()

	value := uint32(os.Getpid())

	if err := objs.SelfPid.Set(value); err != nil {
		log.Fatal("Update self_pid failed: ", err)
	}

	tp, err := link.Tracepoint(
		"exceptions",
		"page_fault_user",
		objs.GetPgFault,
		nil,
	)
	if err != nil {
		log.Fatal(
			"Attaching to tracepoint:exceptions:page_fault_user failed: ",
			err,
		)
	}
	defer tp.Close()

	numCPU, err := ebpf.PossibleCPU()
	if err != nil {
		log.Fatal("Getting possible CPU count failed: ", err)
	}

	log.Printf(
		"Attached. Interval: %ds, Top-N: %d. Press Ctrl+C to exit.",
		*interval,
		*topN,
	)

	ticker := time.NewTicker(time.Duration(*interval) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			printStats(objs.Pchm, *topN, numCPU)

		case <-stopper:
			log.Println("Stopping...")
			return
		}
	}
}

func collectStats(m *ebpf.Map, numCPU int) ([]processStats, error) {
	const batchSize = 256

	keys := make([]uint32, batchSize)
	values := make([]valT, batchSize*numCPU)

	var (
		cursor  ebpf.MapBatchCursor
		results []processStats
	)

	for {
		count, err := m.BatchLookupAndDelete(&cursor, keys, values, nil)

		for i := 0; i < count; i++ {
			stat := processStats{PID: keys[i]}

			for _, v := range values[i*numCPU : (i+1)*numCPU] {
				stat.Faults += v.Faults
				stat.Writes += v.Writes

				if stat.Comm == "" {
					stat.Comm = strings.TrimRight(string(v.Comm[:]), "\x00")
				}
			}

			results = append(results, stat)
		}

		if err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				break
			}
			return nil, fmt.Errorf("batch lookup and delete failed: %w", err)
		}

		if count == 0 {
			break
		}
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].Faults == results[j].Faults {
			return results[i].PID < results[j].PID
		}

		return results[i].Faults > results[j].Faults
	})

	return results, nil
}

func printStats(m *ebpf.Map, n int, numCPU int) {
	results, err := collectStats(m, numCPU)
	if err != nil {
		log.Printf("Reading BPF map failed: %v", err)
		return
	}

	fmt.Println()
	fmt.Printf("%-10s %-16s %12s %12s\n", "PID", "COMM", "FAULTS", "WRITES")
	fmt.Println(strings.Repeat("-", 53))

	if len(results) == 0 {
		fmt.Println("No page faults recorded.")
		return
	}

	if len(results) > n {
		results = results[:n]
	}

	for _, stat := range results {
		fmt.Printf(
			"%-10d %-16s %12d %12d\n",
			stat.PID,
			stat.Comm,
			stat.Faults,
			stat.Writes,
		)
	}
}
