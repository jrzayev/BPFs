//
// Created by Javid Rzayev 12/14/2026
//

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

func main() {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("RemoveMemlock failed: ", err)
	}

	var objs bpfObjects
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatal("Loading eBPF objects failed: ", err)
	}
	defer objs.Close()

	kp, err := link.Kprobe("oom_kill_process", objs.OomKillProcess, nil)
	if err != nil {
		log.Fatal("Attach kprobe/oom_kill_process failed: ", err)
	}
	defer kp.Close()

	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stopper)

	rd, err := ringbuf.NewReader(objs.Rb)
	if err != nil {
		log.Fatal("Create new reader to event failed: ", err)
	}
	defer rd.Close()

	go func() {
		<-stopper
		if err := rd.Close(); err != nil {
			log.Printf("Closing ringbuf reader: %v", err)
		}
	}()

	fmt.Printf("%-9s %-24s %-24s %-6s %-14s %-9s %s\n",
		"TIME", "TRIGGER", "VICTIM", "ADJ", "CONSTRAINT", "PAGES", "REASON")

	var event bpfEvent
	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				break
			}
			log.Printf("Reading from reader failed: %v", err)
			continue
		}

		if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &event); err != nil {
			log.Printf("Parsing ringbuf event: %v", err)
			continue
		}

		fmt.Printf("%-9s %-24s %-24s %-6d %-14s %-9d %s\n",
			time.Now().Format("15:04:05"),
			fmt.Sprintf("%s(%d)", int8ToString(event.TrigComm[:]), event.TrigPid),
			fmt.Sprintf("%s(%d)", int8ToString(event.VictimComm[:]), event.VictimPid),
			event.OomScoreAdj,
			constraintName(event.Constraint),
			event.Totalpages,
			int8ToString(event.Message[:]),
		)
	}
}

func int8ToString(b []int8) string {
	buf := make([]byte, len(b))
	for i, v := range b {
		buf[i] = byte(v)
	}
	return unix.ByteSliceToString(buf)
}

func constraintName(c uint32) string {
	switch c {
	case 0:
		return "none"
	case 1:
		return "cpuset"
	case 2:
		return "memory_policy"
	case 3:
		return "memcg"
	}
	return "unknown"
}
