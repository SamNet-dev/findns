package scanner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func ips(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("10.0.%d.%d", i/256, i%256)
	}
	return out
}

func pass(context.Context, string, time.Duration) (bool, Metrics) { return true, Metrics{"x": 1} }

func names(rs []IPRecord) []string {
	out := []string{}
	for _, r := range rs {
		out = append(out, r.IP)
	}
	return out
}

func TestRunPoolLimits(t *testing.T) {
	for _, workers := range []int{-5, 0, 1, 7, 1000} {
		calls := 0
		got := RunPool(context.Background(), ips(20), workers, second, pass, func(done, total, p, f int) {
			calls++
			if done != calls || total != 20 || p != done || f != 0 {
				t.Errorf("progress %d %d %d %d", done, total, p, f)
			}
		})
		if len(got) != 20 || calls != 20 {
			t.Errorf("%d workers: %d results, %d calls", workers, len(got), calls)
		}
	}
	if got := RunPool(context.Background(), nil, 5, second, pass, nil); len(got) != 0 {
		t.Error(got)
	}
}

func TestRunPoolPanicFailsOnlyThatIP(t *testing.T) {
	got := RunPool(context.Background(), ips(3), 2, second, func(_ context.Context, ip string, _ time.Duration) (bool, Metrics) {
		if ip == "10.0.0.1" {
			panic("boom")
		}
		return true, nil
	}, nil)
	for _, r := range got {
		if r.OK != (r.IP != "10.0.0.1") {
			t.Errorf("%+v", r)
		}
	}
}

func TestRunPoolCancelDoesNotLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	for range 20 {
		ctx, cancel := context.WithCancel(context.Background())
		var n atomic.Int32
		got := RunPool(ctx, ips(500), 20, second, func(ctx context.Context, _ string, _ time.Duration) (bool, Metrics) {
			if n.Add(1) > 100 {
				cancel()
				<-ctx.Done()
				return false, nil
			}
			return true, nil
		}, nil)
		cancel()
		// Every finished check is reported, and none that was cut short.
		if len(got) != 100 {
			t.Fatalf("%d results, want 100", len(got))
		}
	}
	time.Sleep(50 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+5 {
		t.Errorf("goroutines: %d -> %d", before, after)
	}
}

// metric returns a check that passes every IP and reports a fixed value for it.
func metric(key string, values map[string]float64) CheckFunc {
	return func(_ context.Context, ip string, _ time.Duration) (bool, Metrics) {
		time.Sleep(time.Duration(len(ip)) * time.Microsecond)
		return true, Metrics{key: values[ip]}
	}
}

func TestChainOrder(t *testing.T) {
	list := []string{"a", "b", "c", "d"}
	steps := []Step{
		{Name: "ping", SortBy: "ping_ms", Check: metric("ping_ms", map[string]float64{"a": 4, "b": 3, "c": 2, "d": 1})},
		{Name: "nxdomain", SortBy: "hijack", Check: metric("hijack", nil)}, // all equal: keeps the ping order
	}
	r := RunChain(context.Background(), list, 4, steps, nil, nil)
	if got := names(r.Passed); !reflect.DeepEqual(got, []string{"d", "c", "b", "a"}) {
		t.Errorf("ties lost the earlier order: %v", got)
	}
	steps = append(steps, Step{Name: "edns", SortBy: "edns_max", Check: metric("edns_max", map[string]float64{"a": 1232, "b": 512, "c": 1232, "d": 900})})
	r = RunChain(context.Background(), list, 4, steps, nil, nil)
	want := []string{"c", "a", "d", "b"} // largest first, then the lower ping
	if got := names(r.Passed); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	// Batches that are merged and ranked end up in the same order.
	var merged ChainReport
	for _, ip := range list {
		merged.Merge(RunChain(context.Background(), []string{ip}, 1, steps, nil, nil))
	}
	merged.Rank(steps)
	if got := names(merged.Passed); !reflect.DeepEqual(got, want) {
		t.Errorf("batches: got %v, want %v", got, want)
	}
	if merged.Steps[2].Tested != 4 || len(merged.Steps) != 3 {
		t.Errorf("steps not added up: %+v", merged.Steps)
	}
}

func TestChainInterrupted(t *testing.T) {
	// stopAt cancels the scan when the n-th check of the given step starts.
	run := func(stopStep, n int) ChainReport {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var steps []Step
		for i := range 3 {
			var calls atomic.Int32
			steps = append(steps, Step{Name: fmt.Sprint("s", i), Check: func(ctx context.Context, ip string, _ time.Duration) (bool, Metrics) {
				if i == stopStep && int(calls.Add(1)) == n {
					cancel()
					return false, nil
				}
				return ip != "10.0.0.0" || i != 0, Metrics{"m": 1}
			}})
		}
		return RunChain(ctx, ips(10), 1, steps, nil, nil)
	}
	for _, tt := range []struct{ step, n, passed, failed, partial int }{
		{0, 1, 0, 0, 0}, // nothing finished
		{0, 6, 0, 1, 4}, // first step: 5 tested, one of them failed
		{1, 4, 0, 1, 9}, // middle step: everything after step 0 is unfinished
		{2, 4, 3, 1, 6}, // last step: 3 are really done
		{9, 1, 9, 1, 0}, // not interrupted
	} {
		r := run(tt.step, tt.n)
		if len(r.Passed) != tt.passed || len(r.Failed) != tt.failed || len(r.Partial) != tt.partial || r.Interrupted != (tt.step < 9) {
			t.Errorf("stop at %d/%d: passed %d failed %d partial %d interrupted %v, want %+v",
				tt.step, tt.n, len(r.Passed), len(r.Failed), len(r.Partial), r.Interrupted, tt)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := RunChain(ctx, ips(5), 2, []Step{{Name: "s", Check: pass}}, nil, nil)
	if len(r.Passed)+len(r.Partial) != 0 || !r.Interrupted {
		t.Errorf("cancelled before the start: %+v", r)
	}
}

func TestResume(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "r.json")
	steps := []Step{{Name: "ping"}, {Name: "nxdomain"}}
	load := func() (ChainReport, bool, error) { return LoadForResume(path, "t.x", steps) }

	if _, ok, err := load(); ok || err != nil {
		t.Errorf("no file: %v %v", ok, err)
	}
	report := ChainReport{Domain: "t.x", Pipeline: StepNames(steps), Interrupted: true,
		Steps:  []StepResult{{Name: "ping", Tested: 3}},
		Passed: []IPRecord{{IP: "1.1.1.1"}}, Failed: []IPRecord{{IP: "2.2.2.2"}}, Partial: []IPRecord{{IP: "3.3.3.3"}}}
	if err := WriteChainReport(report, path); err != nil {
		t.Fatal(err)
	}
	r, ok, err := load()
	if !ok || err != nil || len(r.Passed) != 1 || len(r.Failed) != 1 || r.Partial != nil || r.Interrupted {
		t.Errorf("%+v %v %v", r, ok, err)
	}
	if _, _, err := LoadForResume(path, "other.x", steps); err == nil {
		t.Error("accepted another domain")
	}
	if _, _, err := LoadForResume(path, "t.x", steps[:1]); err == nil {
		t.Error("accepted other steps")
	}
	for name, content := range map[string]string{
		"truncated":        `{"passed": [`,
		"empty":            ``,
		"single check":     `{"passed":[{"ip":"1.1.1.1"}],"failed":[]}`,
		"old, other steps": `{"steps":[{"name":"ping"}],"passed":[],"failed":[]}`,
	} {
		os.WriteFile(path, []byte(content), 0o644)
		if _, _, err := load(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	os.WriteFile(path, []byte(`{"steps":[{"name":"ping"},{"name":"nxdomain"}],"passed":[],"failed":[]}`), 0o644)
	if _, ok, err := load(); !ok || err != nil {
		t.Errorf("report from an old version: %v %v", ok, err)
	}
}

func TestSaveScan(t *testing.T) {
	dir := t.TempDir()
	js := filepath.Join(dir, "r.json")
	list := DefaultIPListPath(js)
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }

	if err := SaveScan(ChainReport{}, js, list); err != nil || exists(list) {
		t.Errorf("empty scan: %v, list exists: %v", err, exists(list))
	}
	if b, _ := os.ReadFile(js); !strings.Contains(string(b), `"passed": []`) || !strings.Contains(string(b), `"failed": []`) {
		t.Errorf("null instead of a list: %s", b)
	}
	SaveScan(ChainReport{Passed: []IPRecord{{IP: "1.1.1.1"}}}, js, list)
	if b, _ := os.ReadFile(list); string(b) != "1.1.1.1\n" {
		t.Errorf("%q", b)
	}
	SaveScan(ChainReport{}, js, list)
	if b, _ := os.ReadFile(list); len(b) != 0 {
		t.Errorf("old list survived: %q", b)
	}
	if err := SaveScan(ChainReport{}, filepath.Join(dir, "no", "r.json"), list); err == nil {
		t.Error("no error for a missing folder")
	}
	if files, _ := os.ReadDir(dir); len(files) != 2 {
		t.Errorf("temporary files left: %v", files)
	}

	if err := CheckWritable(js); err != nil {
		t.Error(err)
	}
	fresh := filepath.Join(dir, "new.json")
	for _, tt := range []struct {
		a, b string
		want bool
	}{{js, js, true}, {js, dir + "/./r.json", true}, {js, list, false}, {fresh, dir + "/x/../new.json", true}, {"", "", false}} {
		if SameFile(tt.a, tt.b) != tt.want {
			t.Errorf("SameFile(%q, %q) is not %v", tt.a, tt.b, tt.want)
		}
	}
	if err := CheckWritable(fresh); err != nil || exists(fresh) {
		t.Errorf("%v, created: %v", err, exists(fresh))
	}
	for _, bad := range []string{dir, filepath.Join(dir, "no", "x")} {
		if CheckWritable(bad) == nil {
			t.Errorf("%s is writable?", bad)
		}
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link.json")
		os.Symlink(js, link)
		WriteReport([]Result{{IP: "9.9.9.9", OK: true}}, link)
		if b, _ := os.ReadFile(js); !strings.Contains(string(b), "9.9.9.9") {
			t.Error("the symlink was replaced instead of followed")
		}
		if err := WriteReport(nil, "/dev/full"); runtime.GOOS == "linux" && err == nil {
			t.Error("no error for a full disk")
		}
	}
}

func TestValidate(t *testing.T) {
	key := strings.Repeat("ab", 32)
	good := func(edit func(*Options)) Options { o := DefaultOptions(); edit(&o); return o }
	for name, o := range map[string]Options{
		"defaults": good(func(o *Options) {}),
		"dnstt":    good(func(o *Options) { o.Domain, o.Pubkey, o.EDNS = "t.x.com", key, true }),
		"doh":      good(func(o *Options) { o.Domain, o.Pubkey, o.DoH, o.Vaydns = "t.x.com.", key, true, true }),
		"no cap":   good(func(o *Options) { o.QuerySize = 0 }),
	} {
		if err := o.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, o := range map[string]Options{
		"zero value":            {},
		"no workers":            good(func(o *Options) { o.Workers = 0 }),
		"negative count":        good(func(o *Options) { o.Count = -1 }),
		"huge timeout":          good(func(o *Options) { o.Timeout = 9999999999 % (1 << 31) }),
		"key without domain":    good(func(o *Options) { o.Pubkey = key }),
		"EDNS without domain":   good(func(o *Options) { o.EDNS = true }),
		"short key":             good(func(o *Options) { o.Domain, o.Pubkey = "t.x", "abc" }),
		"URL as domain":         good(func(o *Options) { o.Domain = "https://t.x" }),
		"space in domain":       good(func(o *Options) { o.Domain = "t x" }),
		"long label":            good(func(o *Options) { o.Domain = strings.Repeat("a", 64) + ".x" }),
		"missing cert":          good(func(o *Options) { o.Domain, o.Cert = "t.x", "/nope" }),
		"vaydns without key":    good(func(o *Options) { o.Domain, o.Vaydns = "t.x", true }),
		"EDNS in DoH mode":      good(func(o *Options) { o.Domain, o.EDNS, o.DoH = "t.x", true, true }),
		"tiny query size":       good(func(o *Options) { o.QuerySize = 10 }),
		"EDNS size over 16 bit": good(func(o *Options) { o.EDNSSize = 70000 }),
	} {
		if o.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
