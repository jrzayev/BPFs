//
// Created by Javid Rzayev 12/17/2026
//

package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

type stat struct {
	min, max, sum, count uint64
	comm                 string
}

func (s *stat) add(e bpfEvent) {
	if s.count == 0 || e.LatencyNs < s.min {
		s.min = e.LatencyNs
	}
	if e.LatencyNs > s.max {
		s.max = e.LatencyNs
	}
	s.sum += e.LatencyNs
	s.count++
	s.comm = commString(e.Comm)
}

func (s *stat) print(name string) {
	if s.count == 0 {
		fmt.Printf("%-6s no events\n", name)
		return
	}
	fmt.Printf("%-6s min %-10v avg %-10v max %-10v comm %s\n", name,
		time.Duration(s.min), time.Duration(s.sum/s.count), time.Duration(s.max), s.comm)
}

func commString(c [16]int8) string {
	b := make([]byte, 0, len(c))
	for _, v := range c {
		if v == 0 {
			break
		}
		b = append(b, byte(v))
	}
	return string(b)
}

func main() {
	n := flag.Int("n", 1000, "number of kicks")
	flag.Parse()

	var objs bpfObjects
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("load: %v", err)
	}
	defer objs.Close()

	rd, err := ringbuf.NewReader(objs.Rb)
	if err != nil {
		log.Fatalf("ringbuf: %v", err)
	}
	defer rd.Close()

	var stats [2]stat
	for i := 0; i < *n; i++ {
		if _, err := objs.Kick.Run(&ebpf.RunOptions{}); err != nil {
			log.Fatalf("kick: %v", err)
		}
		for j := 0; j < 2; j++ {
			rd.SetDeadline(time.Now().Add(time.Second))
			rec, err := rd.Read()
			if err != nil {
				log.Fatalf("read: %v", err)
			}
			var e bpfEvent
			if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &e); err != nil {
				log.Fatalf("parse: %v", err)
			}
			if e.Kind < 2 {
				stats[e.Kind].add(e)
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	stats[0].print("timer")
	stats[1].print("wq")
}
