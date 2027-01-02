package hokuto

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLongRemovalKeepsPathsOffTheCommandLine(t *testing.T) {
	dir := t.TempDir()
	var paths []string
	for i := range 500 {
		path := filepath.Join(dir, fmt.Sprintf("Theme with spaces 'and quotes' -%03d", i))
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	short := shortenRemoval(exec.Command("rm", append([]string{"-f"}, paths...)...))
	if got := strings.Join(short.Args, " "); got != "xargs -0 -r rm -f --" {
		t.Fatalf("command line %q", got)
	}

	execCtx := &Executor{Context: context.Background()}
	if err := execCtx.Run(exec.Command("rm", append([]string{"-f", "--"}, paths...)...)); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("%d files left", len(left))
	}

	few := exec.Command("rm", "-f", "one", "two")
	if shortenRemoval(few) != few {
		t.Fatal("short removal rewritten")
	}
}
