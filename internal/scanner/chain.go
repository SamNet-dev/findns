package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"time"
)

type Step struct {
	Name    string
	Timeout time.Duration
	Check   CheckFunc
	SortBy  string
}

type StepResult struct {
	Name    string  `json:"name"`
	Tested  int     `json:"tested"`
	Passed  int     `json:"passed"`
	Failed  int     `json:"failed"`
	Seconds float64 `json:"duration_secs"`
}

type ChainReport struct {
	// Domain and Pipeline say what was tested, so that --resume does not mix the
	// results of two different scans.
	Domain   string   `json:"domain,omitempty"`
	Pipeline []string `json:"pipeline,omitempty"`

	Steps []StepResult `json:"steps"`

	// Passed holds only resolvers that passed every step of the pipeline.
	Passed []IPRecord `json:"passed"`
	Failed []IPRecord `json:"failed"`

	// An interrupted scan leaves resolvers that passed some steps and were not
	// tested further. They are neither passed nor failed.
	Interrupted bool       `json:"interrupted,omitempty"`
	Partial     []IPRecord `json:"partial,omitempty"`
}

type ProgressFactory func(stepName string) ProgressFunc

// RunChain runs the steps one after another. Only resolvers that pass a step go
// on to the next one. A line per step goes to log, if log is not nil.
func RunChain(ctx context.Context, ips []string, workers int, steps []Step, newProgress ProgressFactory, log io.Writer) ChainReport {
	if log == nil {
		log = io.Discard
	}
	fmt.Fprintf(log, "chain: %d IPs, %d steps\n", len(ips), len(steps))

	report := ChainReport{Pipeline: StepNames(steps)}
	metrics := make(map[string]Metrics)
	current := ips
	records := func(ips []string) []IPRecord {
		out := make([]IPRecord, 0, len(ips))
		for _, ip := range ips {
			out = append(out, IPRecord{IP: ip, Metrics: metrics[ip]})
		}
		return out
	}

	for i, step := range steps {
		if ctx.Err() != nil {
			report.Interrupted = true
			if i > 0 {
				report.Partial = records(current)
			}
			return report
		}
		var progress ProgressFunc
		if newProgress != nil {
			progress = newProgress(step.Name)
		}

		start := time.Now()
		results := RunPool(ctx, current, workers, step.Timeout, step.Check, progress)
		sr := StepResult{Name: step.Name, Tested: len(results), Seconds: time.Since(start).Seconds()}

		verdict := make(map[string]Result, len(results))
		for _, r := range results {
			verdict[r.IP] = r
		}
		// Go through the old order: resolvers that tie on this step then keep
		// their rank from the step before.
		var passed, untested []string
		for _, ip := range current {
			r, tested := verdict[ip]
			switch {
			case !tested:
				untested = append(untested, ip)
			case r.OK:
				passed = append(passed, ip)
				if metrics[ip] == nil {
					metrics[ip] = make(Metrics)
				}
				for k, v := range r.Metrics {
					metrics[ip][k] = v
				}
			default:
				report.Failed = append(report.Failed, IPRecord{IP: ip})
			}
		}
		if step.SortBy != "" {
			sort.SliceStable(passed, func(a, b int) bool {
				return metricLess(metrics[passed[a]], metrics[passed[b]], step.SortBy)
			})
		}
		sr.Passed, sr.Failed = len(passed), sr.Tested-len(passed)
		report.Steps = append(report.Steps, sr)
		fmt.Fprintf(log, "  %-18s %d tested | %d pass | %d fail | %.1fs\n",
			step.Name+":", sr.Tested, sr.Passed, sr.Failed, sr.Seconds)

		if len(untested) > 0 {
			report.Interrupted = true
			if i == len(steps)-1 {
				report.Passed = records(passed)
				passed = nil
			}
			if i > 0 {
				passed = append(passed, untested...)
			}
			report.Partial = records(passed)
			return report
		}
		current = passed
	}
	report.Passed = records(current)
	return report
}

func StepNames(steps []Step) []string {
	names := make([]string, len(steps))
	for i, s := range steps {
		names[i] = s.Name
	}
	return names
}

// Merge adds the results of another run of the same pipeline.
func (r *ChainReport) Merge(other ChainReport) {
	for _, s := range other.Steps {
		i := slices.IndexFunc(r.Steps, func(have StepResult) bool { return have.Name == s.Name })
		if i < 0 {
			r.Steps = append(r.Steps, s)
			continue
		}
		r.Steps[i].Tested += s.Tested
		r.Steps[i].Passed += s.Passed
		r.Steps[i].Failed += s.Failed
		r.Steps[i].Seconds += s.Seconds
	}
	r.Passed = append(r.Passed, other.Passed...)
	r.Failed = append(r.Failed, other.Failed...)
	r.Partial = append(r.Partial, other.Partial...)
	r.Interrupted = r.Interrupted || other.Interrupted
}

// Rank sorts the passed resolvers in the order that one run of the steps gives:
// by the metric of the last step, then of the step before it, and so on.
func (r *ChainReport) Rank(steps []Step) {
	sort.SliceStable(r.Passed, func(i, j int) bool {
		a, b := r.Passed[i].Metrics, r.Passed[j].Metrics
		for k := len(steps) - 1; k >= 0; k-- {
			if key := steps[k].SortBy; key != "" {
				if metricLess(a, b, key) {
					return true
				}
				if metricLess(b, a, key) {
					return false
				}
			}
		}
		return false
	})
}

// LoadForResume reads the report of an earlier scan. It refuses a file that does
// not belong to the same domain and steps. ok is false if there is no such file.
func LoadForResume(path, domain string, steps []Step) (report ChainReport, ok bool, err error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return report, false, nil
	}
	if err != nil {
		return report, false, err
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return report, false, fmt.Errorf("%s is damaged or not a findns report (%w); move it away to start over", path, err)
	}
	if len(report.Pipeline) == 0 && len(report.Steps) == 0 {
		return report, false, fmt.Errorf("%s is not the result of a scan; use another -o file", path)
	}
	// Reports from before v0.3.0 have no pipeline and no domain, only steps.
	have := report.Pipeline
	if len(have) == 0 {
		for _, s := range report.Steps {
			have = append(have, s.Name)
		}
	}
	want := StepNames(steps)
	if !slices.Equal(have, want) || (len(report.Pipeline) > 0 && report.Domain != domain) {
		return report, false, fmt.Errorf("%s is from another scan (domain %q, steps %v), but this one has domain %q, steps %v; use another -o file",
			path, report.Domain, have, domain, want)
	}
	// Resolvers that were not tested to the end are tested again from the start.
	report.Partial, report.Interrupted = nil, false
	return report, true, nil
}
