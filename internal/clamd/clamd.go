// Package clamd is a minimal client for the clamd socket protocol.
package clamd

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Result is the outcome of a scan.
type Result struct {
	Infected  bool
	Signature string
}

// ErrScan is wrapped by errors clamd reports for a scan (as opposed to
// transport failures).
var ErrScan = errors.New("clamd scan error")

// Client talks to one clamd. It opens a connection per command.
type Client struct {
	network string
	address string
}

// New parses addr: "unix:///path", "tcp://host:port" or a bare socket path.
func New(addr string) (*Client, error) {
	switch {
	case strings.HasPrefix(addr, "unix://"):
		return &Client{"unix", strings.TrimPrefix(addr, "unix://")}, nil
	case strings.HasPrefix(addr, "tcp://"):
		return &Client{"tcp", strings.TrimPrefix(addr, "tcp://")}, nil
	case strings.HasPrefix(addr, "/"):
		return &Client{"unix", addr}, nil
	}
	return nil, fmt.Errorf("clamd: unsupported address %q", addr)
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, c.network, c.address)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	return conn, nil
}

func (c *Client) send(ctx context.Context, cmd string) (net.Conn, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(conn, "z"+cmd+"\x00"); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func readReply(conn net.Conn) (string, error) {
	s, err := bufio.NewReader(conn).ReadString(0)
	if err != nil && !(errors.Is(err, io.EOF) && s != "") {
		return "", err
	}
	return strings.TrimRight(s, "\x00\n"), nil
}

func (c *Client) simple(ctx context.Context, cmd string) (string, error) {
	conn, err := c.send(ctx, cmd)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return readReply(conn)
}

// Ping returns nil if clamd answers PONG.
func (c *Client) Ping(ctx context.Context) error {
	r, err := c.simple(ctx, "PING")
	if err != nil {
		return err
	}
	if r != "PONG" {
		return fmt.Errorf("clamd: unexpected PING reply %q", r)
	}
	return nil
}

// Version returns the clamd version string.
func (c *Client) Version(ctx context.Context) (string, error) {
	return c.simple(ctx, "VERSION")
}

// ScanPath asks clamd to scan a file it can read at path.
func (c *Client) ScanPath(ctx context.Context, path string) (Result, error) {
	r, err := c.simple(ctx, "SCAN "+path)
	if err != nil {
		return Result{}, err
	}
	return ParseReply(r)
}

// ScanStream sends r to clamd with INSTREAM.
func (c *Client) ScanStream(ctx context.Context, r io.Reader) (Result, error) {
	conn, err := c.send(ctx, "INSTREAM")
	if err != nil {
		return Result{}, err
	}
	defer conn.Close()
	buf := make([]byte, 64*1024)
	var hdr [4]byte
	var werr error
	for werr == nil {
		n, rerr := r.Read(buf)
		if n > 0 {
			binary.BigEndian.PutUint32(hdr[:], uint32(n))
			if _, werr = conn.Write(hdr[:]); werr == nil {
				_, werr = conn.Write(buf[:n])
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return Result{}, rerr
		}
	}
	if werr == nil {
		binary.BigEndian.PutUint32(hdr[:], 0)
		_, werr = conn.Write(hdr[:])
	}
	reply, rerr := readReply(conn)
	if werr != nil {
		// clamd may have rejected the stream early (size limit); prefer its reason.
		if rerr == nil {
			if res, perr := ParseReply(reply); perr != nil || res.Infected {
				return res, perr
			}
		}
		return Result{}, werr
	}
	if rerr != nil {
		return Result{}, rerr
	}
	return ParseReply(reply)
}

// ParseReply interprets a clamd scan reply such as "stream: Eicar FOUND".
func ParseReply(reply string) (Result, error) {
	i := strings.LastIndex(reply, ": ")
	if i < 0 {
		return Result{}, fmt.Errorf("%w: unparseable reply %q", ErrScan, reply)
	}
	msg := reply[i+2:]
	switch {
	case msg == "OK":
		return Result{}, nil
	case strings.HasSuffix(msg, " FOUND"):
		return Result{Infected: true, Signature: strings.TrimSuffix(msg, " FOUND")}, nil
	case strings.HasSuffix(msg, " ERROR"):
		return Result{}, fmt.Errorf("%w: %s", ErrScan, strings.TrimSuffix(msg, " ERROR"))
	}
	return Result{}, fmt.Errorf("%w: unexpected reply %q", ErrScan, reply)
}

// DefaultTimeout bounds control commands (PING/VERSION).
const DefaultTimeout = 5 * time.Second
