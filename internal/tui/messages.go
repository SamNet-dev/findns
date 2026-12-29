package tui

import (
	"time"

	"github.com/SamNet-dev/findns/internal/scanner"
)

// The messages of a scan carry the scan they belong to, so that late ones from
// an earlier scan can be ignored.

type progressMsg struct {
	scan      *scanHandle
	stepIndex int
	done      int
	total     int
	passed    int
	failed    int
}

type scanDoneMsg struct {
	scan    *scanHandle
	report  scanner.ChainReport
	elapsed time.Duration
	err     error // the scan itself went wrong
	saveErr error
	saved   bool
}

type tickMsg struct{ scan *scanHandle }

type inputLoadedMsg struct {
	input scanner.Input
	path  string // the file it came from, or "" for a built-in list
	err   error
}
