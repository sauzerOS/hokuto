package hokuto

import "testing"

func TestKernelReleaseMatchingAndSelection(t *testing.T) {
	const plain, cachy = "7.2.8-sauzerOS", "7.2.8-sauzerOS_C"
	if pathMentionsKernelRelease("boot/vmlinuz-"+cachy, plain) {
		t.Fatal("linux matched linux-cachyos's image")
	}
	if !pathMentionsKernelRelease("boot/initramfs-"+plain+"-fallback.img", plain) {
		t.Fatal("own initramfs not matched")
	}

	kernels := []kernelCleanupCandidate{{Release: plain}, {Release: cachy, Running: true}}
	if got, err := parseKernelSelection("1\n", kernels); err != nil || !got[0] || got[1] {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := parseKernelSelection("\n", kernels); err != nil || len(got) != 0 {
		t.Fatalf("Enter selected %v, %v", got, err)
	}
	if _, err := parseKernelSelection("2", kernels); err == nil {
		t.Fatal("running kernel selectable")
	}
	kernels[1].Running = false
	if _, err := parseKernelSelection("1,2", kernels); err == nil {
		t.Fatal("every kernel selectable")
	}
}
