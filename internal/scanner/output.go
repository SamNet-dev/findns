package scanner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type IPRecord struct {
	IP      string  `json:"ip"`
	Metrics Metrics `json:"metrics,omitempty"`
}

type Report struct {
	Passed []IPRecord `json:"passed"`
	Failed []IPRecord `json:"failed"`
}

func WriteReport(results []Result, path string) error {
	report := Report{Passed: []IPRecord{}, Failed: []IPRecord{}}
	for _, r := range results {
		if r.OK {
			report.Passed = append(report.Passed, IPRecord{IP: r.IP, Metrics: r.Metrics})
		} else {
			report.Failed = append(report.Failed, IPRecord{IP: r.IP})
		}
	}
	return writeJSON(report, path)
}

func WriteChainReport(report ChainReport, path string) error {
	if report.Passed == nil {
		report.Passed = []IPRecord{}
	}
	if report.Failed == nil {
		report.Failed = []IPRecord{}
	}
	return writeJSON(report, path)
}

// DefaultIPListPath returns the name of the plain IP list that belongs to a JSON
// file: results.json -> results_ips.txt.
func DefaultIPListPath(jsonPath string) string {
	return strings.TrimSuffix(jsonPath, ".json") + "_ips.txt"
}

// SaveScan writes the JSON report and the plain list of passed IPs. With nothing
// passed it creates no list, but it does empty an old one, which would otherwise
// look like the result of this scan.
func SaveScan(report ChainReport, jsonPath, ipListPath string) error {
	if err := WriteChainReport(report, jsonPath); err != nil {
		return err
	}
	if len(report.Passed) == 0 {
		if _, err := os.Stat(ipListPath); err != nil {
			return nil
		}
	}
	return WriteIPList(report.Passed, ipListPath)
}

func WriteIPList(passed []IPRecord, path string) error {
	var b strings.Builder
	for _, r := range passed {
		b.WriteString(r.IP)
		b.WriteByte('\n')
	}
	return writeFile(path, []byte(b.String()))
}

func writeJSON(v any, path string) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(data, '\n'))
}

// writeFile replaces a file in one step, so that a crash or a full disk cannot
// destroy the results of an earlier scan.
func writeFile(path string, data []byte) error {
	mode := os.FileMode(0o644)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return os.WriteFile(path, data, mode) // a symlink or a device
		}
		mode = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return os.WriteFile(path, data, mode) // the file may be writable when the folder is not
	}
	_, err = tmp.Write(data)
	if e := tmp.Chmod(mode); err == nil {
		err = e
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// CheckWritable reports whether a file can be written, without changing it. Call
// it before a long scan rather than losing the results after it.
func CheckWritable(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err == nil {
		return f.Close()
	}
	if !os.IsNotExist(err) {
		return err
	}
	f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(path)
}

// SameFile reports whether two paths lead to one file. The file need not exist.
func SameFile(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(ia, ib)
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	return errA == nil && errB == nil && absA == absB
}

func PrintStats(mode string, results []Result, duration time.Duration) {
	var passed int
	for _, r := range results {
		if r.OK {
			passed++
		}
	}
	fmt.Printf("%s: %d tested | %d pass | %d fail | %.1fs\n",
		mode, len(results), passed, len(results)-passed, duration.Seconds())
}
