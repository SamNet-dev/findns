package binutil

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestVariants(t *testing.T) {
	for _, tt := range []struct{ os, arch, name, want string }{
		{"linux", "amd64", "dnstt-client", "dnstt-client-linux"},
		{"linux", "amd64", "slipstream-client", "slipstream-client-linux-amd64"},
		{"linux", "arm", "vaydns-client", "vaydns-client-linux-armv7"},
		{"windows", "amd64", "dnstt-client", "dnstt-client.exe"},
		{"windows", "amd64", "vaydns-client", "vaydns-client-windows-amd64.exe"},
	} {
		if v := variants(tt.os, tt.arch, tt.name); !slices.Contains(v, tt.want) {
			t.Errorf("%v lacks %s", v, tt.want)
		}
	}
}

func TestFind(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix permissions")
	}
	dir, path := t.TempDir(), t.TempDir()
	t.Chdir(dir)
	t.Setenv("PATH", path)
	if _, err := Find("dnstt-client"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Error(err)
	}
	file := filepath.Join(dir, "dnstt-client-"+runtime.GOOS)
	os.WriteFile(file, nil, 0o644)
	if _, err := Find("dnstt-client"); err == nil || !strings.Contains(err.Error(), "chmod +x") {
		t.Error(err)
	}
	good := file + "-" + runtime.GOARCH
	os.WriteFile(good, nil, 0o755)
	if got, err := Find("dnstt-client"); err != nil || filepath.Base(got) != filepath.Base(good) {
		t.Error("a file without the x bit hides a usable one:", got, err)
	}
	os.Remove(good)
	os.Chmod(file, 0o755)
	if got, err := Find("dnstt-client"); err != nil || filepath.Base(got) != filepath.Base(file) {
		t.Error(got, err)
	}
	inPath := filepath.Join(path, "dnstt-client")
	os.WriteFile(inPath, nil, 0o755)
	if got, _ := Find("dnstt-client"); got != inPath {
		t.Error("PATH does not come first:", got)
	}
}
