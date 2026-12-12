package inspect

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// stderrKept is how much of a tool's standard error is kept for the log.
	stderrKept = 4 << 10
	// maxAnswer bounds one line of a long-lived tool's answer.
	maxAnswer = 64 << 10
	// waitDelay is how long a tool's output is waited for after it has ended.
	waitDelay = time.Second
)

// tail keeps the last stderrKept bytes written to it.
type tail struct {
	mu sync.Mutex
	b  []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if over := len(t.b) - stderrKept; over > 0 {
		t.b = t.b[:copy(t.b, t.b[over:])]
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.b))
}

// process is a running tool, confined, in its own process group.
type process struct {
	cmd    *exec.Cmd
	stderr *tail
	exited chan struct{} // closed once the process has been reaped
	err    error         // what Wait returned; read after exited
}

// start runs the tool at path under the filter, by way of the supervisor's own exec command. stdin and stdout may be
// nil, for none. The caller keeps its own ends of any pipe, and closes the tool's ends once start has returned.
func start(self []string, dir string, stdin, stdout *os.File, path string, args ...string) (*process, error) {
	argv := slices.Concat(self[1:], []string{"exec", path}, args)
	cmd := exec.Command(self[0], argv...) //nolint:gosec,noctx // the tools are the image's own; kill ends them
	cmd.Env = []string{}
	cmd.Dir = dir
	// The interface values must stay nil for no file: a nil *os.File in one is not nil.
	if stdin != nil {
		cmd.Stdin = stdin
	}
	if stdout != nil {
		cmd.Stdout = stdout
	}
	p := &process{cmd: cmd, stderr: &tail{}, exited: make(chan struct{})}
	cmd.Stderr = p.stderr
	cmd.WaitDelay = waitDelay
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("inspect: starting %s: %w", path, err)
	}
	go func() {
		p.err = cmd.Wait()
		close(p.exited)
	}()
	return p, nil
}

// kill ends the tool and everything it started, and waits for it.
func (p *process) kill() {
	select {
	case <-p.exited:
		return // its process group's number may already be another's
	default:
	}
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	<-p.exited
}

// failure describes how a tool that has ended failed.
func (p *process) failure() error {
	err := p.err
	if err == nil {
		err = errors.New("it ended")
	}
	if s := p.stderr.String(); s != "" {
		return fmt.Errorf("%w: %s", err, s)
	}
	return err
}

// worker is a long-lived tool and the pipes it is asked through.
type worker struct {
	*process
	in  *os.File
	out *os.File
	r   *bufio.Reader
}

func (w *worker) close() {
	w.kill()
	_ = w.in.Close()
	_ = w.out.Close()
}

// pool holds the idle processes of one long-lived tool. A request takes one or starts one, so there are at most as
// many as requests running at once, and only one that has answered in full is used again.
type pool struct {
	self []string
	dir  string
	path string
	args []string

	mu     sync.Mutex
	idle   []*worker
	closed bool
}

func (p *pool) take() (*worker, error) {
	p.mu.Lock()
	for len(p.idle) > 0 {
		w := p.idle[len(p.idle)-1]
		p.idle = p.idle[:len(p.idle)-1]
		select {
		case <-w.exited:
			w.close()
		default:
			p.mu.Unlock()
			return w, nil
		}
	}
	p.mu.Unlock()

	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer func() { _ = inR.Close() }()
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inW.Close()
		return nil, err
	}
	defer func() { _ = outW.Close() }()
	proc, err := start(p.self, p.dir, inR, outW, p.path, p.args...)
	if err != nil {
		_ = inW.Close()
		_ = outR.Close()
		return nil, err
	}
	return &worker{process: proc, in: inW, out: outR, r: bufio.NewReaderSize(outR, maxAnswer)}, nil
}

func (p *pool) put(w *worker) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		w.close()
		return
	}
	p.idle = append(p.idle, w)
}

func (p *pool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, w := range p.idle {
		w.close()
	}
	p.idle = nil
}

// ask sends one request and returns the line that answers it, which check must accept. A process that fails, takes
// longer than timeout, answers anything else, or whose request is cancelled is killed.
func (p *pool) ask(ctx context.Context, req []byte, timeout time.Duration, check func([]byte) error) error {
	w, err := p.take()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stop := context.AfterFunc(ctx, w.kill)

	// The request is written while the answer is read: a tool that answers early must not leave both waiting.
	wrote := make(chan error, 1)
	go func() {
		_, err := w.in.Write(req)
		wrote <- err
	}()
	line, err := w.r.ReadSlice('\n')
	if err == nil {
		err = <-wrote
	}
	if err == nil && w.r.Buffered() > 0 {
		err = errors.New("more than one answer")
	}
	if err == nil {
		err = check(line)
	}
	switch {
	case !stop():
		w.close()
		return fmt.Errorf("inspect: %s: %w", p.path, ctx.Err())
	case err != nil:
		w.close()
		if s := w.stderr.String(); s != "" {
			return fmt.Errorf("inspect: %s: %w: %s", p.path, err, s)
		}
		return fmt.Errorf("inspect: %s: %w", p.path, err)
	}
	p.put(w)
	return nil
}
