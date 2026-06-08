package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/VieiraGabrielAlexandre/open-sre/internal/app"
)

var version = "0.1.0"

func main() {
	root := &cobra.Command{
		Use:     "opensre",
		Short:   "OpenSRE — evidence-based SRE maturity auditor",
		Version: version,
	}

	root.AddCommand(newAuditCmd())
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func newAuditCmd() *cobra.Command {
	var opts app.AuditOptions

	cmd := &cobra.Command{
		Use:   "audit <path>",
		Short: "Audit a repository for SRE maturity",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.Path = args[0]
			score, err := app.Audit(opts)
			if err != nil {
				return err
			}
			if opts.FailUnder > 0 && score < opts.FailUnder {
				fmt.Fprintf(os.Stderr, "\nFailed: score %d is below threshold %d\n", score, opts.FailUnder)
				os.Exit(2)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&opts.Output, "output", "o", "", "Write report to file (e.g. report.md)")
	cmd.Flags().StringVar(&opts.Format, "format", "", "Output format: text or markdown")
	cmd.Flags().IntVar(&opts.FailUnder, "fail-under", 0, "Exit with code 2 if score is below this threshold")
	cmd.Flags().BoolVarP(&opts.Verbose, "verbose", "v", false, "Show detailed evidence for each finding")

	return cmd
}
