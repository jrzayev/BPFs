package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

var (
	interval = flag.Int("i", 5, "Refresh interval in seconds")
	topN     = flag.Int("n", 20, "Number of top entries")
)

type entry struct {
	Pid     uint32
	Comm    string
	Syscall uint32
	Count   uint64
}

func loadSyscallNames() map[uint32]string {
	names := make(map[uint32]string)

	paths := []string{
		"/usr/include/x86_64-linux-gnu/asm/unistd_64.h",
		"/usr/include/asm/unistd_64.h",
	}

	re := regexp.MustCompile(`^#define __NR_(\w+)\s+(\d+)`)

	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			continue
		}

		scanner := bufio.NewScanner(file)

		for scanner.Scan() {
			matches := re.FindStringSubmatch(scanner.Text())
			if len(matches) != 3 {
				continue
			}

			n, err := strconv.ParseUint(matches[2], 10, 32)
			if err != nil {
				continue
			}

			names[uint32(n)] = matches[1]
		}

		file.Close()

		if len(names) > 0 {
			break
		}
	}

	return names
}

func syscallName(id uint32, names map[uint32]string) string {
	if name, ok := names[id]; ok {
		return name
	}

	return fmt.Sprintf("unknown_%d", id)
}

func commString[T any](comm *T) string {
	b := unsafe.Slice((*byte)(unsafe.Pointer(comm)), unsafe.Sizeof(*comm))
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func collectStats(m *ebpf.Map) ([]entry, error) {
	var entries []entry

	const batchSize = 256

	keys := make([]bpfM_key, batchSize)
	values := make([]bpfM_val, batchSize)

	var cursor ebpf.MapBatchCursor

	for {
		count, err := m.BatchLookupAndDelete(
			&cursor,
			keys,
			values,
			nil,
		)

		for i := 0; i < count; i++ {
			entries = append(entries, entry{
				Pid:     keys[i].Pid,
				Comm:    commString(&values[i].Comm),
				Syscall: keys[i].SyscallId,
				Count:   values[i].Count,
			})
		}

		if err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				break
			}
			return nil, fmt.Errorf(
				"batch lookup and delete failed: %w", err,
			)
		}

		if count == 0 {
			break
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Count > entries[j].Count
	})

	return entries, nil
}

func printStats(m *ebpf.Map, top int, names map[uint32]string) {
	entries, err := collectStats(m)
	if err != nil {
		log.Printf("Reading map failed: %v", err)
		return
	}

	fmt.Printf("\n%-8s %-16s %-24s %s\n",
		"PID", "COMM", "SYSCALL", "COUNT")

	limit := min(top, len(entries))

	for _, e := range entries[:limit] {
		fmt.Printf("%-8d %-16s %-24s %d\n",
			e.Pid,
			e.Comm,
			syscallName(e.Syscall, names),
			e.Count,
		)
	}
}

func main() {
	flag.Parse()

	if *interval <= 0 {
		log.Fatal("Interval must be greater than zero")
	}

	if *topN <= 0 {
		log.Fatal("Top N must be greater than zero")
	}

	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stopper)

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("Removing memlock failed:", err)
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
		"raw_syscalls",
		"sys_enter",
		objs.TpRawSyscallsSysEnter,
		nil,
	)
	if err != nil {
		log.Fatal("Attaching to tracepoint/raw_syscalls/sys_enter failed: ", err)
	}
	defer tp.Close()

	names := loadSyscallNames()

	log.Printf("Attached. Interval: %ds, Top: %d. Press Ctrl+C to exit.",
		*interval, *topN)

	ticker := time.NewTicker(time.Duration(*interval) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			printStats(objs.StatMap, *topN, names)

		case <-stopper:
			log.Println("Stopping...")
			return
		}
	}
}
