package executor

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

var (
	// ErrTimeout marks a run that exceeded its wall-clock timeout.
	ErrTimeout = errors.New("executor: timeout")
	// ErrContainerExecutionDisabled is returned by the stub container runner
	// unless Config.Execute is explicitly enabled.
	ErrContainerExecutionDisabled = errors.New("executor: container execution disabled (stub)")
)

// RunRequest is the runner-level process invocation (no shell).
type RunRequest struct {
	Binary  string
	Args    []string
	Dir     string
	Env     []string // KEY=VALUE appended to the runner's environment
	Stdin   string
	Timeout time.Duration
}

// RunOutput captures process results even on failure/timeout.
type RunOutput struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Elapsed  time.Duration
}

// Runner executes a CLI harness either on the host (local dev) or in a
// container sandbox.
type Runner interface {
	Run(ctx context.Context, req RunRequest) (RunOutput, error)
}

// LocalRunner runs the harness CLI directly on the host via exec.CommandContext.
type LocalRunner struct{}

func (LocalRunner) Run(ctx context.Context, req RunRequest) (RunOutput, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if req.Binary == "" {
		return RunOutput{ExitCode: -1}, errors.New("executor: empty binary")
	}
	runCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(runCtx, req.Binary, req.Args...)
	cmd.Dir = req.Dir
	cmd.Env = append(os.Environ(), req.Env...)
	cmd.Stdin = strings.NewReader(req.Stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = 2 * time.Second
	started := time.Now()
	err := cmd.Run()
	out := RunOutput{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Elapsed: time.Since(started)}
	if runCtx.Err() == context.DeadlineExceeded {
		out.ExitCode = -1
		return out, fmt.Errorf("%w after %s", ErrTimeout, req.Timeout)
	}
	if ctx.Err() != nil {
		out.ExitCode = -1
		return out, ctx.Err()
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			out.ExitCode = ee.ExitCode()
		} else {
			out.ExitCode = -1
		}
		return out, err
	}
	out.ExitCode = 0
	return out, nil
}
