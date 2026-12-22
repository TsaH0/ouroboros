package recon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ErrOutputTruncated is returned with the first part of the output when a
// command printed more than the limit. Providers may use that part.
var ErrOutputTruncated = errors.New("output limit reached, the rest was discarded")

const (
	defaultMaxOutput = 32 << 20
	maxStderr        = 32 << 10
)

// DefaultCommandRunner is the default implementation of CommandRunner
// using os/exec with context support.
type DefaultCommandRunner struct {
	// MaxOutput bounds the bytes of output kept in memory (0 = 32 MiB).
	MaxOutput int
}

// limitedBuffer keeps the first max bytes written to it and discards the rest.
// The buffer is not embedded: io.Copy would use its ReadFrom and skip Write.
type limitedBuffer struct {
	buf    bytes.Buffer
	max    int
	full   bool
	onFull func()
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); len(p) > room {
		b.buf.Write(p[:room])
		if !b.full && b.onFull != nil {
			b.onFull()
		}
		b.full = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

// Run executes the given command and returns its stdout. A command that prints
// more than MaxOutput is stopped; the whole lines before the limit are returned
// with ErrOutputTruncated.
func (r DefaultCommandRunner) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	limit := r.MaxOutput
	if limit <= 0 {
		limit = defaultMaxOutput
	}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	stdout := &limitedBuffer{max: limit, onFull: stop}
	stderr := &limitedBuffer{max: maxStderr}
	cmd := exec.CommandContext(runCtx, name, args...)
	cmd.Env = os.Environ()
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 5 * time.Second // do not wait for children that keep stdout open
	err := cmd.Run()
	if stdout.full {
		out := stdout.buf.Bytes()
		return out[:bytes.LastIndexByte(out, '\n')+1], fmt.Errorf("%s: %w", name, ErrOutputTruncated)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, fmt.Errorf("%s failed: %w: %s", name, err, strings.TrimSpace(stderr.buf.String()))
		}
		return nil, fmt.Errorf("%s failed: %w", name, err)
	}
	return stdout.buf.Bytes(), nil
}
