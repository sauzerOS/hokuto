package hokuto

import (
	"slices"
	"testing"
)

// systemd optionally needs cryptsetup and btrfs-progs, which need systemd.
func TestOptionalCycleIsBuiltOnceWhenInstalled(t *testing.T) {
	for _, installed := range []bool{true, false} {
		cfg, repo := withTempDependencyRepo(t)
		writeTestPackage(t, repo, "systemd", "cryptsetup optional\nbtrfs-progs make optional\n")
		writeTestPackage(t, repo, "lvm2", "systemd make\n")
		writeTestPackage(t, repo, "cryptsetup", "lvm2\n")
		writeTestPackage(t, repo, "btrfs-progs", "systemd make\n")
		if installed {
			writeInstalledTestPackage(t, "systemd")
		}
		plan, err := resolveBuildPlan([]string{"systemd"}, map[string]bool{"systemd": true}, false, cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		settleOptionalRebuilds(plan)

		at := slices.Index(plan.Order, "systemd")
		rebuilt := len(plan.PostRebuilds["systemd"]) > 0
		if installed && (at != len(plan.Order)-1 || rebuilt) {
			t.Fatalf("installed: want systemd once and last, got %v, rebuilds %v", plan.Order, plan.PostRebuilds)
		}
		if !installed && (at != 0 || !rebuilt) {
			t.Fatalf("not installed: want systemd first and rebuilt, got %v, rebuilds %v", plan.Order, plan.PostRebuilds)
		}
		pm := &ParallelManager{Config: cfg, BuildPlan: plan, Completed: map[string]bool{}, Pending: slices.Clone(plan.Order)}
		if installed && (pm.canBuild("systemd") || !pm.canBuild("lvm2")) {
			t.Fatal("installed: lvm2 builds first, systemd waits for its optional dependencies")
		}
	}
}
