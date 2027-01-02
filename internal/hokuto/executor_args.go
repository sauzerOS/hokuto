package hokuto

import (
	"os/exec"
	"strings"
)

// maxLoggedArgs is the most argument bytes a removal passes on its command
// line. sudo sends the whole line to syslog before running it, in many
// messages when it is long, and blocks while the log daemon does not keep up:
// removing a package with thousands of files then appears to hang.
const maxLoggedArgs = 4 * 1024

// shortenRemoval turns a long "rm [flags] paths" into "xargs -0 rm [flags]",
// with the paths on standard input. Anything else is returned unchanged.
func shortenRemoval(cmd *exec.Cmd) *exec.Cmd {
	if len(cmd.Args) < 2 || cmd.Args[0] != "rm" || cmd.Stdin != nil {
		return cmd
	}
	first := 1
	for first < len(cmd.Args) && strings.HasPrefix(cmd.Args[first], "-") {
		first++
		if cmd.Args[first-1] == "--" {
			break
		}
	}
	flags, paths := cmd.Args[1:first], cmd.Args[first:]
	size := 0
	for _, path := range paths {
		size += len(path) + 1
	}
	if size <= maxLoggedArgs {
		return cmd
	}

	args := append([]string{"-0", "-r", "rm"}, flags...)
	if len(flags) == 0 || flags[len(flags)-1] != "--" {
		args = append(args, "--")
	}
	short := exec.Command("xargs", args...)
	short.Stdin = strings.NewReader(strings.Join(paths, "\x00") + "\x00")
	short.Stdout, short.Stderr = cmd.Stdout, cmd.Stderr
	short.Env, short.Dir = cmd.Env, cmd.Dir
	return short
}
