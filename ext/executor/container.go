package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ContainerConfig describes how to run a harness inside a hardened container.
//
// Isolation notes (plan §2):
//   - The host workdir (containing graph.yaml/brief.md and harness output) is
//     the only bind mount; it is mounted read-write so the session can write
//     artifacts/results, while the container root is --read-only with a small
//     noexec /tmp tmpfs.
//   - No /var/run/docker.sock mount is ever added: the sandbox cannot talk to
//     the host Docker daemon or escape via nested containers.
//   - Capabilities are dropped (--cap-drop ALL), no-new-privileges is set, and
//     network mode defaults to "none". For egress, point NetworkMode at a
//     dedicated broker network and configure EgressProxy/HTTP(S)_PROXY env.
//   - Env vars are passed to docker as `-e KEY` only (docker reads the value
//     from the client environment), so credentials never appear in argv.
//   - Graph snapshot content is never on argv: only the in-container file path
//     exists on the mounted workdir.
//
// This milestone ships the command builder + an opt-in execution path; it is
// a stub by default (ErrContainerExecutionDisabled) because the sandbox image
// with the harness CLIs is provisioned separately.
type ContainerConfig struct {
	DockerBinary    string
	Image           string
	NetworkMode     string // default "none"; e.g. "artex-egress"
	EgressProxy     string
	ReadOnly        bool
	CapDrop         bool
	NoNewPrivileges bool
	ContainerBinary string // binary inside image; defaults to req.Binary
	WorkDirMount    string // default "/work"
	ExtraArgs       []string
	ExtraMounts     []string
	// Execute must be explicitly set to true to actually invoke docker.
	Execute bool
}

func (c ContainerConfig) withDefaults(req RunRequest) ContainerConfig {
	if c.DockerBinary == "" {
		c.DockerBinary = "docker"
	}
	if c.Image == "" {
		c.Image = "artex-ext-executor:latest"
	}
	if c.NetworkMode == "" {
		c.NetworkMode = "none"
	}
	if c.WorkDirMount == "" {
		c.WorkDirMount = "/work"
	}
	return c
}

// BuildCommand returns the docker binary + argv for one session run.
func (c ContainerConfig) BuildCommand(req RunRequest) (string, []string) {
	c = c.withDefaults(req)
	args := []string{"run", "--rm", "-i"}
	args = append(args, "--network", c.NetworkMode)
	// Hardening is always applied; the legacy bool fields are kept only so a
	// config struct can decode older profiles without surprises.
	args = append(args, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true")
	args = append(args, "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m")
	if req.Dir != "" {
		args = append(args, "--mount", "type=bind,source="+req.Dir+",target="+c.WorkDirMount+",rw")
	}
	args = append(args, "-w", c.WorkDirMount)
	// Pass env by key only; values stay in the docker client's environment.
	for _, kv := range req.Env {
		if i := strings.IndexByte(kv, '='); i > 0 {
			args = append(args, "-e", kv[:i])
		}
	}
	for _, m := range c.ExtraMounts {
		args = append(args, "--mount", m)
	}
	args = append(args, c.ExtraArgs...)
	args = append(args, c.Image)
	binary := c.ContainerBinary
	if binary == "" {
		binary = req.Binary
	}
	if binary != "" {
		args = append(args, binary)
	}
	args = append(args, req.Args...)
	return c.DockerBinary, args
}

// Run executes the container command when Execute is enabled; otherwise it is
// a stub returning ErrContainerExecutionDisabled.
func (c ContainerConfig) Run(ctx context.Context, req RunRequest) (RunOutput, error) {
	if !c.Execute {
		return RunOutput{ExitCode: -1}, ErrContainerExecutionDisabled
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}
	bin, args := c.BuildCommand(req)
	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Env = append(os.Environ(), req.Env...)
	cmd.Stdin = strings.NewReader(req.Stdin)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = 2 * time.Second
	started := time.Now()
	err := cmd.Run()
	out := RunOutput{Stdout: []byte(stdout.String()), Stderr: []byte(stderr.String()), Elapsed: time.Since(started)}
	if runCtx.Err() == context.DeadlineExceeded {
		out.ExitCode = -1
		return out, fmt.Errorf("%w after %s", ErrTimeout, req.Timeout)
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
