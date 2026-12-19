package firewalllog

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// Group is the netlink group Andaru's rules log to. pfBlockerNG's log to group 2.
	Group = 1
	// Journal is the native socket of the journal namespace firewall.
	Journal = "/run/systemd/journal.firewall/socket"

	// buffer is how many bytes of packets wait in the kernel while the journal is busy.
	buffer = 8 << 20
	// copied is how many bytes the kernel hands over of each packet: its headers.
	copied = 128
	// delay is how long the kernel may gather packets before it hands them over, in hundredths of a second. Its default,
	// 1 s, would put an entry's time as much behind its packet's.
	delay = 10
)

// Run writes the packets of Group to the journal until ctx ends. Packets wait in one place only, the kernel's buffer: while
// the journal is busy or missing Run waits too, and what the buffer then cannot hold the kernel drops, and numbers.
func Run(ctx context.Context, log *slog.Logger) error {
	socket, err := open(Group, buffer)
	if err != nil {
		return err
	}
	ended := make(chan error, 1)
	go func() { ended <- read(socket, Group, &journal{path: Journal, log: log, wait: wait}) }()
	select {
	case err := <-ended:
		return err
	case <-ctx.Done():
		return nil // the program ends here, and read with it
	}
}

// open asks for the packets of a netlink group. The kernel's answer is the socket's first message.
func open(group uint16, buffer int) (socket int, err error) {
	socket, err = unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return 0, fmt.Errorf("open a netlink socket: %w", err)
	}
	if err := unix.SetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, buffer); err != nil {
		unix.Close(socket)
		return 0, fmt.Errorf("set the netlink socket's buffer: %w", err)
	}
	if err := unix.Sendto(socket, request(group), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(socket)
		return 0, fmt.Errorf("ask for netlink group %d: %w", group, err)
	}
	return socket, nil
}

// request binds the socket to group, with sequence numbers.
func request(group uint16) []byte {
	b := make([]byte, unix.NLMSG_HDRLEN)
	binary.NativeEndian.PutUint16(b[4:], configMessage)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	b = binary.BigEndian.AppendUint16(append(b, unix.AF_UNSPEC, unix.NFNETLINK_V0), group)
	b = append(b, attribute(configCommand, []byte{1})...)                                             // bind
	b = append(b, attribute(configMode, append(binary.BigEndian.AppendUint32(nil, copied), 2, 0))...) // copy the packet
	b = append(b, attribute(configTimeout, binary.BigEndian.AppendUint32(nil, delay))...)
	b = append(b, attribute(configFlags, []byte{0, 1})...) // number each packet
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	return b
}

// read writes what the socket receives to the journal. It ends only with an error.
func read(socket int, group uint16, to *journal) error {
	names := interfaceNames{lookup: func(index uint32) string {
		i, err := net.InterfaceByIndex(int(index))
		if err != nil {
			return "" // it is gone
		}
		return i.Name
	}}
	var next uint32 // the sequence number of the next packet
	b := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(socket, b, 0)
		if errors.Is(err, unix.ENOBUFS) || errors.Is(err, unix.EINTR) {
			continue // the next packet's number says how many the full buffer lost
		}
		if err != nil {
			return fmt.Errorf("read netlink group %d: %w", group, err)
		}
		for kind, body := range messages(b[:n]) {
			switch {
			case kind == unix.NLMSG_ERROR && len(body) >= 4:
				// EPERM also says that another program has the group.
				if code := int32(binary.NativeEndian.Uint32(body)); code != 0 {
					return fmt.Errorf("take netlink group %d: %w", group, unix.Errno(-code))
				}
			case kind == packetMessage:
				p := readPacket(body)
				if p.numbered {
					if lost := p.seq - next; lost > 0 {
						to.write(lossEntry(lost))
					}
					next = p.seq + 1
				}
				now := time.Now()
				if e := entry(p, names.name(p.in, now), names.name(p.out, now)); e != nil {
					to.write(e)
				}
			}
		}
	}
}

// journal is a journal's native socket.
type journal struct {
	path string
	log  *slog.Logger
	wait func() // between two tries
	conn *net.UnixConn
}

func wait() { time.Sleep(100 * time.Millisecond) }

// write hands the journal an entry, and waits while it is busy or missing, as early in the boot.
func (j *journal) write(entry []byte) {
	for waits := false; ; waits = true {
		var err error
		if j.conn == nil {
			j.conn, err = net.DialUnix("unixgram", nil, &net.UnixAddr{Name: j.path, Net: "unixgram"})
		}
		if err == nil {
			if _, err = j.conn.Write(entry); err == nil {
				return
			}
			j.conn.Close()
			j.conn = nil
		}
		if !waits {
			j.log.Warn("the firewall log waits for its journal", "err", err)
		}
		j.wait()
	}
}
