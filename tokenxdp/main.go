//
// Created by Javid Rzayev 12/17/2026
//

package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

var (
	childFlag = flag.Bool("child", false, "Run as child process")
	cmds      = flag.String("cmds", "map_create:prog_load:btf_load", "delegate_cmds")
	maps      = flag.String("maps", "array", "delegate_maps")
	progs     = flag.String("progs", "xdp:socket_filter", "delegate_progs")
	attachs   = flag.String("attachs", "any", "delegate_attachs")
)

func sendFd(sock, fd int) error {
	return unix.Sendmsg(sock, []byte{0}, unix.UnixRights(fd), nil, 0)
}

func recvFd(sock int) (int, error) {
	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(sock, make([]byte, 1), oob, 0)
	if err != nil {
		return 0, err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return 0, err
	}
	if len(msgs) == 0 {
		return 0, errors.New("no fd received")
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil {
		return 0, err
	}
	return fds[0], nil
}

func parent() {
	sudo_uid, _ := strconv.Atoi(os.Getenv("SUDO_UID"))
	sudo_gid, _ := strconv.Atoi(os.Getenv("SUDO_GID"))
	binary, _ := os.Executable()
	fmt.Println("I am parent")
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		log.Fatal(err)
	}
	out := os.NewFile(uintptr(fds[1]), "child-socket")
	cmd := exec.Command(binary, "-child")
	cmd.ExtraFiles = []*os.File{out}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWNS | syscall.CLONE_NEWUSER |
			syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{
			{
				ContainerID: 0,
				HostID:      sudo_uid,
				Size:        1,
			},
		},
		GidMappings: []syscall.SysProcIDMap{
			{
				ContainerID: 0,
				HostID:      sudo_gid,
				Size:        1,
			},
		},
		Credential: &syscall.Credential{
			Uid: 0,
			Gid: 0,
		},
	}
	err = cmd.Start()
	if err != nil {
		log.Fatal(err)
	}
	out.Close()
	fmt.Println("parent: child started")
	fsfd, err := recvFd(fds[0])
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("parent got fd: %d\n", fsfd)

	opts := [][2]string{
		{"delegate_cmds", *cmds},
		{"delegate_maps", *maps},
		{"delegate_progs", *progs},
		{"delegate_attachs", *attachs},
	}
	for _, o := range opts {
		if err := unix.FsconfigSetString(fsfd, o[0], o[1]); err != nil {
			log.Fatal("fsconfig ", o[0], ": ", err)
		}
	}
	if err := unix.FsconfigCreate(fsfd); err != nil {
		log.Fatal("fsconfig create: ", err)
	}
	mntfd, err := unix.Fsmount(fsfd, unix.FSMOUNT_CLOEXEC, 0)
	if err != nil {
		log.Fatal("fsmount: ", err)
	}
	if err := sendFd(fds[0], mntfd); err != nil {
		log.Fatal("send mnt fd: ", err)
	}
	cmd.Wait()
}

func child() {
	fmt.Println("I am child")

	uid_map_data, _ := os.ReadFile("/proc/self/uid_map")
	fmt.Print(string(uid_map_data))

	status_data, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(status_data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			fmt.Println(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")))
			break
		}
	}

	fd, err := unix.Fsopen("bpf", unix.FSOPEN_CLOEXEC)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("child fsopen fd: %d\n", fd)

	if err := sendFd(3, fd); err != nil {
		log.Fatal(err)
	}

	mntfd, err := recvFd(3)
	if err != nil {
		log.Fatal("recv mnt fd: ", err)
	}

	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		log.Fatal("make / private: ", err)
	}

	if err := unix.MoveMount(mntfd, "", unix.AT_FDCWD, "/sys/fs/bpf", unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		log.Fatal("move_mount: ", err)
	}

	var objs bpfObjects

	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("loading BPF objects: %v", err)
	}
	defer objs.Close()

	iface, err := net.InterfaceByName("lo")
	if err != nil {
		log.Fatalf("finding lo: %v", err)
	}

	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		log.Fatal("socket: ", err)
	}

	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		unix.Close(s)
		log.Fatal("NewIfreq: ", err)
	}

	ifr.SetUint16(unix.IFF_UP)
	if err := unix.IoctlIfreq(s, unix.SIOCSIFFLAGS, ifr); err != nil {
		unix.Close(s)
		log.Fatal("IoctlIfreq: ", err)
	}

	if err := unix.Close(s); err != nil {
		log.Fatal("close socket: ", err)
	}

	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.XdpHandler,
		Interface: iface.Index,
		Flags:     link.XDPGenericMode,
	})
	if err != nil {
		log.Fatalf("attaching XDP: %v", err)
	}
	defer xdpLink.Close()

	fmt.Println("XDP attached to lo (generic mode)")

	conn, err := net.Dial("udp", "127.0.0.1:9")
	if err != nil {
		log.Fatal("net.Dial: ", err)
	}
	defer conn.Close()

	for range 5 {
		conn.Write([]byte("hello"))
	}

	var stats bpfStats
	if err := objs.StatsMap.Lookup(uint32(0), &stats); err != nil {
		log.Fatal("lookup: ", err)
	}
	fmt.Printf("Packets: %d, Bytes: %d\n", stats.Packets, stats.Bytes)
	mi, _ := os.ReadFile("/proc/self/mountinfo")
	for _, line := range strings.Split(string(mi), "\n") {
		if strings.Contains(line, "delegate_") {
			fmt.Println(line)
		}
	}
}

func main() {
	flag.Parse()

	if *childFlag {
		child()
		return
	}
	if os.Geteuid() != 0 {
		log.Fatal("Run with sudo\n")
	}
	parent()
}
