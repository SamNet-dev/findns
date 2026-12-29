package main

import (
	"github.com/SamNet-dev/findns/internal/tui"
	"github.com/spf13/cobra"
)

func init() {
	cfg := tui.DefaultConfig()
	tuiCmd := &cobra.Command{
		Use:   "tui",
		Short: "Interactive terminal UI for scanning",
		Long: `Launch an interactive menu-driven interface.

All flags are optional — they pre-populate the TUI configuration fields.
You can still change any value from the TUI before starting the scan.

Examples:
  findns tui
  findns tui --domain t.example.com --workers 100 --skip-ping
  findns tui -i resolvers.txt --domain t.example.com
  findns tui --doh --domain t.example.com --output results.json`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return tui.Run(cfg)
		},
	}
	// These hide the persistent flags of the same names, whose defaults are for
	// the other commands.
	tui.BindFlags(tuiCmd.Flags(), &cfg)
	rootCmd.AddCommand(tuiCmd)
}
