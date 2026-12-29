// Package binutil provides helpers for locating companion binaries.
package binutil

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// variants returns the file names to look for. Besides the plain name these are
// the names of the release downloads, so that nobody has to rename a file.
func variants(goos, goarch, name string) []string {
	names := []string{name, name + "-" + goos + "-" + goarch, name + "-" + goos}
	if goarch == "arm" {
		names = append(names, name+"-"+goos+"-armv7")
	}
	if goos == "windows" {
		for i := range names {
			names[i] += ".exe"
		}
	}
	return names
}

// Find looks for a program in PATH, in the current directory (which
// exec.LookPath skips on Linux) and next to findns itself.
func Find(name string) (string, error) {
	names := variants(runtime.GOOS, runtime.GOARCH, name)
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p, nil
		}
	}

	var dirs []string
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, wd)
	}
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	var notExecutable error
	for _, dir := range dirs {
		for _, n := range names {
			path := filepath.Join(dir, n)
			info, err := os.Stat(path)
			if err != nil || info.IsDir() {
				continue
			}
			if !isExecutable(info) {
				if notExecutable == nil {
					notExecutable = fmt.Errorf("%s is not executable; run: chmod +x %s", path, path)
				}
				continue
			}
			return path, nil
		}
	}

	if notExecutable != nil {
		return "", notExecutable
	}

	hint := ""
	switch name {
	case "dnstt-client":
		hint = "https://github.com/SamNet-dev/findns/releases/latest"
	case "slipstream-client":
		hint = "https://github.com/Mygod/slipstream-rust/releases"
	case "vaydns-client":
		hint = "https://github.com/net2share/vaydns/releases"
	}
	return "", fmt.Errorf("%s not found in PATH, in the current directory or next to findns\n\nDownload it from %s\nand place it next to findns", name, hint)
}
