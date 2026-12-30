package lab

import (
	"os/exec"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func TestFixtureImport(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("local lab requires python3")
	}
	raw, err := exec.Command(python, "-IB", "lab.py", "capture").Output()
	if err != nil {
		t.Fatal(err)
	}
	store, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for i := 0; i < 2; i++ {
		result, err := store.ImportHAR(raw, traffic.HARImportOptions{})
		if err != nil || result.Imported != 4*(1-i) || result.Skipped != 4*i || result.Failed != 0 || result.Truncated {
			t.Fatalf("import %d: %+v, %v", i+1, result, err)
		}
	}
}
