package recon

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// DefaultCommandRunner is the default implementation of CommandRunner
// using os/exec with context support.
type DefaultCommandRunner struct{}

// Run executes the given command and returns its stdout.
func (DefaultCommandRunner) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = os.Environ()
	cmd.WaitDelay = 5 * time.Second // do not wait for children that keep stdout open
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if exitErr, ok := err.(*exec.ExitError); ok {
			return nil, fmt.Errorf("%s failed: %s: %s", name, exitErr.Error(), string(exitErr.Stderr))
		}
		return nil, fmt.Errorf("%s failed: %w", name, err)
	}
	return out, nil
}
