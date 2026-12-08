//
// Created by Javid Rzayev 12/8/2026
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
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

func main() {
	interval := flag.Int("i", 5, "interval in seconds")
	period := flag.Uint64("p", 1000000, "sample period: one sample every N events")
	top := flag.Int("t", 10, "show top N rows (0 = all)")
	flag.Parse()

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("Removing memlock: ", err)
	}

	var objs bpfObjects
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatal("Loading eBPF objects: ", err)
	}
	defer objs.Close()

	cpus, err := onlineCPUs()
	if err != nil {
		log.Fatal("Reading online CPUs: ", err)
	}

	cyclesFds, err := attachPerf(objs.OnCycles, unix.PERF_COUNT_HW_CPU_CYCLES, *period, cpus)
	if err != nil {
		log.Fatalf("cycles attach failed: %v", err)
	}
	defer closeAll(cyclesFds)
	fmt.Printf("cycles attached on %d CPUs\n", len(cyclesFds))

	instrFds, err := attachPerf(objs.OnInstructions, unix.PERF_COUNT_HW_INSTRUCTIONS, *period, cpus)
	if err != nil {
		log.Fatalf("instructions attach failed: %v", err)
	}
	defer closeAll(instrFds)
	fmt.Printf("instructions attached on %d CPUs\n", len(instrFds))

	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stopper)

	ticker := time.NewTicker(time.Duration(*interval) * time.Second)
	defer ticker.Stop()

	dump := func() {
		rows, err := readStats(objs.Stats)
		if err != nil {
			log.Printf("read: %v", err)
			return
		}
		printStats(rows, *top)
		fmt.Println()
		clearStats(objs.Stats, rows)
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

func attachPerf(prog *ebpf.Program, config uint64, period uint64, cpus []int) ([]int, error) {
	var fds []int
	for _, cpu := range cpus {
		attr := unix.PerfEventAttr{
			Type:   unix.PERF_TYPE_HARDWARE,
			Config: config,
			Sample: period,
			Bits:   unix.PerfBitDisabled,
		}
		attr.Size = uint32(unsafe.Sizeof(attr))

		fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
		if err != nil {
			closeAll(fds)
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EOPNOTSUPP) {
				return nil, fmt.Errorf("cpu %d: hardware PMU event not supported (VM without PMU?): %w", cpu, err)
			}
			return nil, fmt.Errorf("perf_event_open cpu %d: %w", cpu, err)
		}
		fds = append(fds, fd)

		if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_SET_BPF, prog.FD()); err != nil {
			closeAll(fds)
			return nil, fmt.Errorf("PERF_EVENT_IOC_SET_BPF cpu %d: %w", cpu, err)
		}
		if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
			closeAll(fds)
			return nil, fmt.Errorf("PERF_EVENT_IOC_ENABLE cpu %d: %w", cpu, err)
		}
	}
	return fds, nil
}

func closeAll(fds []int) {
	for _, fd := range fds {
		unix.Close(fd)
	}
}

func onlineCPUs() ([]int, error) {
	data, err := os.ReadFile("/sys/devices/system/cpu/online")
	if err != nil {
		return nil, err
	}
	var cpus []int
	for _, part := range strings.Split(strings.TrimSpace(string(data)), ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		start, err := strconv.Atoi(lo)
		if err != nil {
			return nil, fmt.Errorf("bad cpu list %q", data)
		}
		end := start
		if isRange {
			if end, err = strconv.Atoi(hi); err != nil {
				return nil, fmt.Errorf("bad cpu list %q", data)
			}
		}
		for c := start; c <= end; c++ {
			cpus = append(cpus, c)
		}
	}
	return cpus, nil
}

type row struct {
	key bpfKeyT
	val bpfValT
}

func readStats(m *ebpf.Map) ([]row, error) {
	var rows []row
	var k bpfKeyT
	var v bpfValT
	it := m.Iterate()
	for it.Next(&k, &v) {
		rows = append(rows, row{k, v})
	}
	if err := it.Err(); err != nil {
		return rows, err
	}
	return rows, nil
}

func clearStats(m *ebpf.Map, rows []row) {
	for _, r := range rows {
		if err := m.Delete(&r.key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			log.Printf("delete: %v", err)
		}
	}
}

func printStats(rows []row, top int) {
	var totalCycles, totalInstr uint64
	for _, r := range rows {
		totalCycles += r.val.Cycles
		totalInstr += r.val.Instructions
	}

	if len(rows) == 0 {
		fmt.Println("total: no samples")
		return
	}

	sort.Slice(rows, func(i, j int) bool {
		return rows[i].val.Cycles > rows[j].val.Cycles
	})
	if top > 0 && len(rows) > top {
		rows = rows[:top]
	}

	fmt.Printf("%-7s %-16s %4s %15s %15s %6s\n", "PID", "COMM", "CPU", "CYCLES", "INSTR", "IPC")
	for _, r := range rows {
		fmt.Printf("%-7d %-16s %4d %15d %15d %6s\n",
			r.key.Pid, commStr(r.key.Comm[:]), r.key.Cpu,
			r.val.Cycles, r.val.Instructions, ipc(r.val.Instructions, r.val.Cycles))
	}
	fmt.Printf("total: cycles %d  instr %d  IPC %s\n",
		totalCycles, totalInstr, ipc(totalInstr, totalCycles))
}

func ipc(instr, cycles uint64) string {
	if cycles == 0 {
		return "-"
	}
	return fmt.Sprintf("%.2f", float64(instr)/float64(cycles))
}

func commStr[T ~int8 | ~uint8](c []T) string {
	b := make([]byte, 0, len(c))
	for _, ch := range c {
		if ch == 0 {
			break
		}
		b = append(b, byte(ch))
	}
	return string(b)
}
