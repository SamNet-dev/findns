package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/SamNet-dev/findns/internal/data"
	"github.com/SamNet-dev/findns/internal/scanner"
	"github.com/spf13/cobra"
)

var fetchCmd = &cobra.Command{
	Use:   "fetch",
	Short: "Download and merge public resolver lists",
	RunE:  runFetch,
}

func init() {
	fetchCmd.Flags().StringP("output", "o", "resolvers.txt", "output file for merged resolver list")
	fetchCmd.Flags().Bool("local", false, "include 7,800+ known Iranian resolvers (bundled, no download needed)")
	fetchCmd.Flags().Bool("doh", false, "fetch DoH resolver URLs instead of UDP IPs")
	rootCmd.AddCommand(fetchCmd)
}

var udpResolverSources = []struct {
	name string
	url  string
}{
	{"trickest/resolvers", "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt"},
}

var dohResolverSources = []struct {
	name string
	url  string
}{
	{"curl/wiki DNS-over-HTTPS", "https://raw.githubusercontent.com/wiki/curl/curl/DNS-over-HTTPS.md"},
}

func runFetch(cmd *cobra.Command, args []string) error {
	output, _ := cmd.Flags().GetString("output")
	localMode, _ := cmd.Flags().GetBool("local")
	dohMode, _ := cmd.Flags().GetBool("doh")

	if dohMode && localMode {
		return errors.New("--local adds UDP resolvers; it cannot be used with --doh")
	}

	seen := make(map[string]struct{})
	var entries []string

	if dohMode {
		// Add well-known DoH endpoints
		for _, url := range scanner.WellKnownDoH {
			if _, exists := seen[url]; !exists {
				seen[url] = struct{}{}
				entries = append(entries, url)
			}
		}

		// Fetch from DoH sources
		for _, src := range dohResolverSources {
			fmt.Fprintf(os.Stderr, "fetching %s...\n", src.name)
			urls, err := fetchURLList(src.url)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  warning: %v\n", err)
				continue
			}
			added := 0
			for _, u := range urls {
				if _, exists := seen[u]; !exists {
					seen[u] = struct{}{}
					entries = append(entries, u)
					added++
				}
			}
			fmt.Fprintf(os.Stderr, "  +%d DoH endpoints\n", added)
		}
	} else {
		// Fetch UDP resolver IPs from online sources
		for _, src := range udpResolverSources {
			fmt.Fprintf(os.Stderr, "fetching %s...\n", src.name)
			ips, err := fetchIPList(src.url)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  warning: %v\n", err)
				continue
			}
			added := 0
			for _, ip := range ips {
				if _, exists := seen[ip]; !exists {
					seen[ip] = struct{}{}
					entries = append(entries, ip)
					added++
				}
			}
			fmt.Fprintf(os.Stderr, "  +%d resolvers\n", added)
		}

		// Auto-fallback: if no resolvers loaded (online failed or returned empty), use bundled list
		if !localMode && len(entries) == 0 {
			fmt.Fprintf(os.Stderr, "\n  online fetch failed — falling back to bundled Iranian resolvers (no internet needed)\n")
			localMode = true
		}

		// Add known Iranian resolvers from bundled list
		if localMode {
			localIPs, err := data.IRResolvers()
			if err != nil {
				fmt.Fprintf(os.Stderr, "  warning: reading embedded resolvers: %v\n", err)
			} else {
				added := 0
				for _, ip := range localIPs {
					if _, exists := seen[ip]; !exists {
						seen[ip] = struct{}{}
						entries = append(entries, ip)
						added++
					}
				}
				fmt.Fprintf(os.Stderr, "  +%d known Iranian resolvers (bundled, no download needed)\n", added)
			}
		}
	}

	if err := writeLines(output, entries); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %d entries to %s\n", len(entries), output)
	return nil
}

func fetchIPList(url string) ([]string, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var ips []string
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 10*1024*1024))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ip := line
		if host, _, err := net.SplitHostPort(line); err == nil {
			ip = host
		}
		if net.ParseIP(ip) != nil {
			ips = append(ips, ip)
		}
	}
	return ips, sc.Err()
}

func fetchURLList(url string) ([]string, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil {
		return nil, err
	}
	return findDoHURLs(string(body)), nil
}

var dohURLRegex = regexp.MustCompile(`(https://[\w.:\[\]-]+/(?:[\w.-]+/)*dns-query)(?:[^\w-]|$)`)

// findDoHURLs finds DoH endpoints in a text or Markdown list.
func findDoHURLs(text string) []string {
	var urls []string
	for _, m := range dohURLRegex.FindAllStringSubmatch(text, -1) {
		urls = append(urls, m[1])
	}
	return urls
}

// writeLines writes a list, one entry per line.
func writeLines(path string, lines []string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, line := range lines {
		fmt.Fprintln(w, line)
	}
	err = w.Flush()
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}
