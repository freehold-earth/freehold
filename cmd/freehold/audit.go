package main

import "github.com/spf13/cobra"

// newAuditCmd creates the audit command, which groups the commands for an operator's audit record.
func newAuditCmd() *cobra.Command {
	auditCmd := &cobra.Command{
		Use:   "audit",
		Short: "Work with an operator's audit record",
		Long: "Work with an operator's audit record: the file the proxy writes a line to for each request it " +
			"accepts, serves, fails or refuses.",
	}

	auditCmd.AddCommand(newAuditBatchCmd())

	return auditCmd
}
