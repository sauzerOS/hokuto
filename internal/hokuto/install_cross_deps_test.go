package hokuto

import (
	"reflect"
	"testing"
)

// Installing a package from its recipe must not pull in what only its cross
// build needs.
func TestInstallPlanSkipsCrossDependencies(t *testing.T) {
	cfg, repo := withTempDependencyRepo(t)
	writeTestPackage(t, repo, "bash", "")
	writeTestPackage(t, repo, "aarch64-bash", "")
	writeTestPackage(t, repo, "dracut", "bash\naarch64-bash cross\n")

	var plan []string
	if err := resolveBinaryDependencies("dracut", map[string]bool{}, &plan, false, true, cfg, nil, false); err != nil {
		t.Fatal(err)
	}
	if want := []string{"bash", "dracut"}; !reflect.DeepEqual(plan, want) {
		t.Fatalf("plan %v, want %v", plan, want)
	}
}
