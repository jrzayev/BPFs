//
// Created by Javid Rzayev 12/12/2026
//

package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

var (
	interval  = flag.Int("i", 2, "Refresh interval in seconds")
	onlyPid   = flag.Int("p", 0, "Show only the subtree of this PID")
	aliveOnly = flag.Bool("alive", false, "Hide finished processes (unless they have live descendants)")
)

type pnode struct {
	Parent      uint64
	Children    uint64
	NextSibling uint64
	StartNs     uint64
	ExitNs      uint64
	Pid         uint32
	ExitCode    int32
	Exited      uint32
	Comm        [16]byte
}

const pnodeSize = 72

type arena struct {
	b    []byte
	base uint64
}

func openArena(m *ebpf.Map, base uint64) (*arena, func(), error) {
	size := uintptr(m.MaxEntries()) * uintptr(os.Getpagesize())

	hint := *(*unsafe.Pointer)(unsafe.Pointer(&base))

	p, err := unix.MmapPtr(
		m.FD(), 0,
		hint,
		size,
		unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_SHARED,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("mmap arena at %#x: %w", base, err)
	}
	if uint64(uintptr(p)) != base {
		unix.MunmapPtr(p, size)
		return nil, nil, fmt.Errorf("arena mapped at %#x, want %#x", uintptr(p), base)
	}

	a := &arena{b: unsafe.Slice((*byte)(p), size), base: base}
	return a, func() { unix.MunmapPtr(p, size) }, nil
}

func (a *arena) node(ptr uint64) (pnode, uint32, bool) {
	if ptr == 0 {
		return pnode{}, 0, false
	}
	off := uint32(ptr) - uint32(a.base)
	if uint64(off)+pnodeSize > uint64(len(a.b)) {
		return pnode{}, 0, false
	}

	return *(*pnode)(unsafe.Pointer(&a.b[off])), off, true
}

type treeNode struct {
	n        pnode
	children []*treeNode
	alive    bool
}

const (
	maxDepth = 64
	maxNodes = 1 << 20
)

func (a *arena) build(ptr uint64, depth int, seen map[uint32]bool) *treeNode {
	if depth > maxDepth || len(seen) > maxNodes {
		return nil
	}
	n, off, ok := a.node(ptr)
	if !ok || seen[off] {
		return nil
	}
	seen[off] = true

	t := &treeNode{n: n, alive: n.Exited == 0}

	for c := n.Children; c != 0; {
		child := a.build(c, depth+1, seen)
		cn, _, ok := a.node(c)
		if !ok {
			break
		}
		if child != nil {
			t.children = append(t.children, child)
			if child.alive {
				t.alive = true
			}
		}
		c = cn.NextSibling
	}

	for i, j := 0, len(t.children)-1; i < j; i, j = i+1, j-1 {
		t.children[i], t.children[j] = t.children[j], t.children[i]
	}
	return t
}

func find(t *treeNode, pid uint32, out *[]*treeNode) {
	if t.n.Pid == pid {
		*out = append(*out, t)
	}
	for _, c := range t.children {
		find(c, pid, out)
	}
}

func comm(c [16]byte) string {
	s := string(c[:])
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	return s
}

func exitStatus(code int32) string {
	if sig := code & 0x7f; sig != 0 {
		if name := unix.SignalName(syscall.Signal(sig)); name != "" {
			return name
		}
		return fmt.Sprintf("signal %d", sig)
	}
	return fmt.Sprintf("exit=%d", (code>>8)&0xff)
}

func round(d time.Duration) time.Duration {
	switch {
	case d < time.Millisecond:
		return d.Round(time.Microsecond)
	case d < time.Second:
		return d.Round(time.Millisecond)
	default:
		return d.Round(10 * time.Millisecond)
	}
}

func monotonicNow() uint64 {
	var ts unix.Timespec
	unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Nano())
}

func label(n pnode, now uint64) string {
	name := fmt.Sprintf("%s(%d)", comm(n.Comm), n.Pid)

	if n.Exited == 0 {
		s := "+ " + name
		if n.StartNs != 0 && now > n.StartNs {
			s = fmt.Sprintf("%-28s up %v", s, round(time.Duration(now-n.StartNs)))
		}
		return s
	}

	s := fmt.Sprintf("%-28s %-10s", "x "+name, exitStatus(n.ExitCode))
	if n.StartNs != 0 && n.ExitNs > n.StartNs {
		s += " " + round(time.Duration(n.ExitNs-n.StartNs)).String()
	}
	return s
}

func printTree(t *treeNode, prefix string, last bool, now uint64) {
	branch := "├─ "
	next := prefix + "│  "
	if last {
		branch = "└─ "
		next = prefix + "   "
	}
	fmt.Println(prefix + branch + label(t.n, now))

	kids := visible(t.children)
	for i, c := range kids {
		printTree(c, next, i == len(kids)-1, now)
	}
}

func visible(in []*treeNode) []*treeNode {
	if !*aliveOnly {
		return in
	}
	var out []*treeNode
	for _, c := range in {
		if c.alive {
			out = append(out, c)
		}
	}
	return out
}

func render(objs *bpfObjects, a *arena) {
	var rootPtr, nextIdx, dropped uint64
	if err := objs.Root.Get(&rootPtr); err != nil {
		log.Printf("Reading root failed: %v", err)
		return
	}
	objs.NextIdx.Get(&nextIdx)
	objs.Dropped.Get(&dropped)

	tree := a.build(rootPtr, 0, map[uint32]bool{})
	if tree == nil {
		log.Println("Tree is empty: root is not set")
		return
	}
	now := monotonicNow()

	fmt.Print("\033[H\033[2J")
	fmt.Printf("forktree  %s   (+ running, x finished)\n\n", time.Now().Format("15:04:05"))

	if *onlyPid != 0 {
		var found []*treeNode
		find(tree, uint32(*onlyPid), &found)
		if len(found) == 0 {
			fmt.Printf("PID %d not seen yet\n", *onlyPid)
		}
		for _, t := range found {
			printTree(t, "", true, now)
		}
	} else {
		fmt.Println("? (started before forktree)")
		kids := visible(tree.children)
		for i, c := range kids {
			printTree(c, "", i == len(kids)-1, now)
		}
	}

	fmt.Printf("\nnodes: %d  dropped: %d\n", nextIdx-dropped, dropped)
}

func main() {
	flag.Parse()

	if *interval <= 0 {
		log.Fatal("Interval must be greater than zero")
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("Removing memlock failed: ", err)
	}

	spec, err := loadBpf()
	if err != nil {
		log.Fatal("Loading eBPF spec failed: ", err)
	}
	base := spec.Maps["arena"].MapExtra
	if base == 0 {
		log.Fatal("arena map has no map_extra set")
	}

	var objs bpfObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			log.Fatalf("Verifier rejected the program:\n%+v", ve)
		}
		log.Fatal("Loading eBPF objects failed: ", err)
	}
	defer objs.Close()

	a, unmap, err := openArena(objs.Arena, base)
	if err != nil {
		log.Fatal(err)
	}
	defer unmap()

	ret, err := objs.Init.Run(&ebpf.RunOptions{})
	if err != nil {
		log.Fatal("Running init failed: ", err)
	}
	if ret != 0 {
		log.Fatalf("init returned %d (1 = no arena pages, 2 = no root node)", ret)
	}

	for name, prog := range map[string]*ebpf.Program{
		"sched_process_fork": objs.OnFork,
		"sched_process_exec": objs.OnExec,
		"sched_process_exit": objs.OnExit,
	} {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			log.Fatalf("Attaching tp_btf/%s failed: %v", name, err)
		}
		defer l.Close()
	}

	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stopper)

	log.Printf("Attached. Refresh every %ds. Press Ctrl+C to exit.", *interval)

	ticker := time.NewTicker(time.Duration(*interval) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			render(&objs, a)
		case <-stopper:
			log.Println("Stopping...")
			return
		}
	}
}

func init() {
	if unsafe.Sizeof(pnode{}) != pnodeSize {
		panic(fmt.Sprintf("pnode is %d bytes, C struct is %d", unsafe.Sizeof(pnode{}), pnodeSize))
	}
}
