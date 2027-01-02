package hokuto

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// With the AUR's web front end unusable, files come from its git repository.
func TestImportFileFallsBackToGit(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "demo.git")
	for _, args := range [][]string{
		{"init", "-q", repo},
		{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x"},
	} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, "LICENSE"), []byte("text"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"-C", repo, "add", "LICENSE"},
		{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "y"},
	} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	oldRepo, oldPlain := aurRepositoryURL, aurPlainURL
	aurRepositoryURL = filepath.Dir(repo) + "/%s.git"
	// A web front end that only answers 502.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	aurPlainURL = srv.URL + "/%s?h=%s"
	t.Cleanup(func() {
		aurRepositoryURL, aurPlainURL = oldRepo, oldPlain
		srv.Close()
	})

	aur := &aurCheckout{}
	defer aur.remove()
	dest := filepath.Join(t.TempDir(), "files", "LICENSE")
	if err := fetchImportFile("demo", "AUR", "", "LICENSE", dest, aur); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(dest); err != nil || string(data) != "text" {
		t.Fatalf("got %q, %v", data, err)
	}
	if err := fetchImportFile("demo", "AUR", "", "missing", dest+"2", aur); err == nil {
		t.Fatal("missing file reported as fetched")
	}
}
