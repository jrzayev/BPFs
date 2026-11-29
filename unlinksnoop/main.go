//
// Created by Javid Rzayev 11/29/2026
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
		log.Fatal("Removing memlock: ", err)
	}

	var objs bpfObjects
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatal("Loading eBPF objects: ", err)
	}
	defer objs.Close()

	fx, err := link.AttachTracing(link.TracingOptions{
		Program: objs.HandleExit,
	})
	if err != nil {
		log.Fatalf("HandleExit attach failed: %v", err)
	}
	defer fx.Close()
	fmt.Println("Fexit attached to filename_unlinkat")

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

	fmt.Printf("%-9s %-7s %-6s %-16s %-8s %s\n",
		"TIME", "PID", "UID", "COMM", "RET", "FILENAME")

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

		fmt.Printf("%-9s %-7d %-6d %-16s %-8s %s\n",
			time.Now().Format("15:04:05"),
			event.Pid,
			event.Uid,
			int8ToString(event.Comm[:]),
			formatRet(event.Ret),
			int8ToString(event.Filename[:]),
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

func formatRet(ret int32) string {
	if ret >= 0 {
		return "OK"
	}
	errName := unix.ErrnoName(syscall.Errno(-ret))
	if errName != "" {
		return errName
	}
	return fmt.Sprintf("%d", ret)
}
