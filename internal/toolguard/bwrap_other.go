//go:build !linux

package toolguard

import (
	"fmt"
	"os/exec"
	"strings"
)

func wrapWithBwrap(cfg Config, cmd *exec.Cmd) (*exec.Cmd, error) {
	if cmd == nil {
		return nil, fmt.Errorf("nil cmd")
	}
	if cmd.Err != nil {
		return nil, cmd.Err
	}
	switch strings.ToLower(strings.TrimSpace(cfg.BwrapMode)) {
	case "", "off", "0", "false", "no", "auto":
		return cmd, nil
	case "on", "1", "true", "yes":
		return nil, fmt.Errorf("bwrap sandbox is only supported on Linux")
	default:
		return nil, fmt.Errorf("invalid %s mode %q", EnvBwrapSandbox, cfg.BwrapMode)
	}
}
