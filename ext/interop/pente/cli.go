package pente

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// CLI is a thin bridge for invoking pente CLI commands and parsing JSON/JSONL
// output when a pente binary is available. It is optional: all reader/exporter
// functionality works directly on SQLite/PostgreSQL.
type CLI struct {
	Bin     string
	Timeout time.Duration
}

// NewCLI returns a CLI helper using bin (default "pente").
func NewCLI(bin string, timeout time.Duration) *CLI {
	if strings.TrimSpace(bin) == "" {
		bin = "pente"
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &CLI{Bin: bin, Timeout: timeout}
}

// Run executes the pente command and returns stdout/stderr.
func (c *CLI) Run(ctx context.Context, args ...string) (stdout, stderr string, err error) {
	if c == nil {
		return "", "", errors.New("pente CLI helper is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, c.Bin, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

// RunJSON executes the command and unmarshals its stdout as a JSON document.
func (c *CLI) RunJSON(ctx context.Context, args ...string) (any, error) {
	stdout, stderr, err := c.Run(ctx, args...)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = strings.TrimSpace(stdout)
		}
		if msg != "" {
			return nil, fmt.Errorf("pente %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return nil, fmt.Errorf("pente %s: %w", strings.Join(args, " "), err)
	}
	return ParseJSONDocument([]byte(stdout))
}

// RunJSONL executes the command and parses JSON Lines from stdout.
func (c *CLI) RunJSONL(ctx context.Context, args ...string) ([]map[string]any, error) {
	stdout, stderr, err := c.Run(ctx, args...)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = strings.TrimSpace(stdout)
		}
		if msg != "" {
			return nil, fmt.Errorf("pente %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return nil, fmt.Errorf("pente %s: %w", strings.Join(args, " "), err)
	}
	return ParseJSONLines([]byte(stdout))
}

// ParseJSONLines parses tolerant NDJSON/JSONL, skipping blank and non-JSON
// lines (e.g. pente progress/log lines) so CLI output can be mixed.
func ParseJSONLines(data []byte) ([]map[string]any, error) {
	var out []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || (!strings.HasPrefix(line, "{") && !strings.HasPrefix(line, "[")) {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			continue
		}
		out = append(out, obj)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ParseJSONDocument parses either a single JSON value or JSONL into the first
// value / slice of values.
func ParseJSONDocument(data []byte) (any, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty JSON output")
	}
	var v any
	if err := json.Unmarshal(trimmed, &v); err == nil {
		return v, nil
	}
	lines, err := ParseJSONLines(data)
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, errors.New("no JSON value found in output")
	}
	return lines, nil
}
