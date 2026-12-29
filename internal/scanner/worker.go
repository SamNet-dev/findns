package scanner

import (
	"context"
	"math"
	"sort"
	"sync"
	"time"
)

type Metrics map[string]float64

type Result struct {
	IP      string
	OK      bool
	Metrics Metrics
}

// CheckFunc tests one resolver. It must return soon after ctx is cancelled.
type CheckFunc func(ctx context.Context, target string, timeout time.Duration) (bool, Metrics)

type ProgressFunc func(done, total, passed, failed int)

// cancelGrace is how long RunPool waits for running checks after a cancel, so
// that they can stop their child processes.
const cancelGrace = 5 * time.Second

// RunPool checks every IP with the given number of workers. If ctx is cancelled
// it returns only the IPs that got a real verdict: a check that was cut short
// says nothing about its resolver, so it is left out rather than failed.
func RunPool(ctx context.Context, ips []string, workers int, timeout time.Duration, check CheckFunc, onProgress ProgressFunc) []Result {
	if len(ips) == 0 {
		return nil
	}
	workers = min(max(workers, 1), len(ips))

	jobs := make(chan string)
	results := make(chan Result, workers)
	returned := make(chan struct{})
	defer close(returned)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				r := runCheck(ctx, ip, timeout, check)
				if !r.OK && ctx.Err() != nil {
					continue
				}
				select {
				case results <- r:
				case <-returned:
					return
				}
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, ip := range ips {
			if ctx.Err() != nil {
				return
			}
			select {
			case jobs <- ip:
			case <-ctx.Done():
				return
			}
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	var pass, fail int
	out := make([]Result, 0, len(ips))
	cancelled := ctx.Done()
	var grace <-chan time.Time
	for {
		select {
		case r, ok := <-results:
			if !ok {
				return out
			}
			out = append(out, r)
			if r.OK {
				pass++
			} else {
				fail++
			}
			if onProgress != nil {
				onProgress(len(out), len(ips), pass, fail)
			}
		case <-cancelled:
			cancelled = nil
			grace = time.After(cancelGrace)
		case <-grace:
			return out
		}
	}
}

func runCheck(ctx context.Context, ip string, timeout time.Duration, check CheckFunc) (r Result) {
	defer func() {
		if recover() != nil {
			r = Result{IP: ip}
		}
	}()
	ok, m := check(ctx, ip, timeout)
	return Result{IP: ip, OK: ok, Metrics: m}
}

func roundMs(v float64) float64 {
	return math.Round(v*1000) / 1000
}

func millis(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000
}

func average(values []float64) float64 {
	var sum float64
	for _, v := range values {
		sum += v
	}
	return sum / float64(len(values))
}

// metricLess orders two resolvers by one metric, best first. A missing metric
// sorts last. Every metric is "lower is better" except edns_max.
func metricLess(a, b Metrics, key string) bool {
	va, oka := a[key]
	vb, okb := b[key]
	if !oka || !okb {
		return oka && !okb
	}
	if key == "edns_max" {
		return va > vb
	}
	return va < vb
}

func SortByMetric(results []Result, key string) {
	sort.SliceStable(results, func(i, j int) bool {
		return metricLess(results[i].Metrics, results[j].Metrics, key)
	})
}
