package hokuto

import "testing"

func TestAdoptFileOnDisk(t *testing.T) {
	old := &Alternative{B3Sum: "old", State: StateActive, Owners: []string{"nss"}}
	other := &Alternative{B3Sum: "other", State: StateStashed, Owners: []string{"p11-kit"}}
	entry := &FileEntry{Alternatives: []*Alternative{old, other}}

	// The file is now a version already on record.
	got := adoptFileOnDisk(entry, old, alternativeFileInfo{Sum: "other", Type: AlternativeRegular})
	if got != other || other.State != StateActive || old.State != StateStashed {
		t.Fatalf("recorded version not made active: %+v", got)
	}

	// The file is something new: the active record follows it.
	got = adoptFileOnDisk(entry, other, alternativeFileInfo{Sum: "new", Type: AlternativeSymlink, LinkTarget: "./x"})
	if got.B3Sum != "new" || got.Target != "./x" || got.State != StateActive ||
		len(got.Owners) != 1 || got.Owners[0] != "p11-kit" || len(entry.Alternatives) != 2 {
		t.Fatalf("active record not updated: %+v", got)
	}
}
