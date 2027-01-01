package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/freehold-earth/freehold/internal/anchor"
	"github.com/freehold-earth/freehold/internal/audit"
)

// flagBatchDir overrides the configuration's batch_dir.
const flagBatchDir = "batch-dir"

// errBatchIncomplete is returned when a run saved a batch and rejected a receipt or skipped a line.
var errBatchIncomplete = errors.New("the batch was saved without everything the run read")

// batchResult is the result of one run of the audit batch command.
type batchResult struct {
	// malformedLines is the number of lines the run read that are not audit lines.
	malformedLines int

	// name is the name of the batch the run saved.
	name string

	// receiptsBatched is the number of receipts the batch holds.
	receiptsBatched int

	// receiptsRead is the number of receipts the run read.
	receiptsRead int

	// rejected holds the receipts the run read and did not batch, in the order they were read.
	rejected []rejection
}

// batchSettings is the validated configuration of the audit batch command.
type batchSettings struct {
	// auditFile is the path of the operator's audit record.
	auditFile string

	// batchDir is the path of the directory of the operator's batches.
	batchDir string
}

// rejection is a receipt that a run read and did not batch.
type rejection struct {
	// err says why the receipt is not valid.
	err error

	// index is the one-based index of the receipt among those the run read.
	index int
}

// batchSettingsFrom returns the command's settings from the configuration file that cmd names.
// A flag that was given replaces the file's value.
func batchSettingsFrom(cmd *cobra.Command) (batchSettings, error) {
	flags := cmd.Flags()
	path, err := flags.GetString(flagConfig)
	if err != nil {
		return batchSettings{}, err
	}
	if path == "" {
		return batchSettings{}, fmt.Errorf("--%s is not set", flagConfig)
	}

	// The command uses no tolerance, so the file need not state one.
	file, err := readConfig(path, nil)
	if err != nil {
		return batchSettings{}, err
	}
	settings := batchSettings{auditFile: file.AuditFile, batchDir: file.BatchDir}
	if flags.Changed(flagAuditFile) {
		if settings.auditFile, err = flags.GetString(flagAuditFile); err != nil {
			return batchSettings{}, err
		}
	}
	if flags.Changed(flagBatchDir) {
		if settings.batchDir, err = flags.GetString(flagBatchDir); err != nil {
			return batchSettings{}, err
		}
	}

	var errs []error
	if settings.auditFile == "" {
		errs = append(errs, errors.New("audit_file is not set"))
	}
	if settings.batchDir == "" {
		errs = append(errs, errors.New("batch_dir is not set"))
	}
	if len(errs) > 0 {
		return batchSettings{}, fmt.Errorf("the configuration is not usable: %w", errors.Join(errs...))
	}

	return settings, nil
}

// checkComplete returns errBatchIncomplete when the run rejected a receipt or skipped a line, and nil otherwise.
func (r batchResult) checkComplete() error {
	if len(r.rejected) == 0 && r.malformedLines == 0 {
		return nil
	}

	return fmt.Errorf("%w: %d %s rejected and %d %s skipped", errBatchIncomplete,
		len(r.rejected), plural(len(r.rejected), "receipt was", "receipts were"),
		r.malformedLines, plural(r.malformedLines, "line was", "lines were"))
}

// newAuditBatchCmd creates the audit batch command, which closes one batch of an operator's receipts.
func newAuditBatchCmd() *cobra.Command {
	batchCmd := &cobra.Command{
		Use:   "batch",
		Short: "Save one batch of the receipts recorded since the last batch",
		Long: "Read the receipts the proxy has recorded since the last run, and save them as one batch: the list " +
			"that one hash on Cardano will later stand for, so that an end-user can show a receipt is as old as " +
			"it says.\n\n" +
			"Run it once a day, at a time you keep to. Each run saves a new numbered directory under batch_dir, " +
			"also when there was nothing new to read. Nothing is sent anywhere.\n\n" +
			"A run that rejects a receipt or skips a line of the audit record still saves its batch, says what " +
			"it rejected or skipped, and ends with an error.\n\n" +
			"A batch directory holds the secrets that keep one end-user's proof from showing anything about " +
			"another's receipt. Keep it as safe as your audit record, and keep every batch.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			settings, err := batchSettingsFrom(cmd)
			if err != nil {
				return err
			}
			result, err := runBatch(settings)
			if err != nil {
				return err
			}

			if err := result.report(cmd.OutOrStdout(), cmd.ErrOrStderr()); err != nil {
				return err
			}

			return result.checkComplete()
		},
	}

	flags := batchCmd.Flags()
	flags.String(flagConfig, "", "the configuration file (TOML), which must be named")
	flags.String(flagAuditFile, "", "the operator's audit record, in place of the configuration's audit_file")
	flags.String(flagBatchDir, "", "the directory of the operator's batches, in place of the configuration's batch_dir")

	return batchCmd
}

// plural returns one when count is one, and many otherwise.
func plural(count int, one string, many string) string {
	if count == 1 {
		return one
	}

	return many
}

// report writes the saved batch to out, and the lines the run skipped and the receipts it rejected to errOut.
func (r batchResult) report(out io.Writer, errOut io.Writer) error {
	if r.malformedLines > 0 {
		if _, err := fmt.Fprintf(errOut, "skipped %d %s\n", r.malformedLines, plural(r.malformedLines,
			"line of the audit record that is not an audit line",
			"lines of the audit record that are not audit lines")); err != nil {
			return err
		}
	}
	for _, rejected := range r.rejected {
		if _, err := fmt.Fprintf(errOut, "rejected receipt %d of the %d read: %v\n",
			rejected.index, r.receiptsRead, rejected.err); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(out, "saved batch %s with %d %s\n",
		r.name, r.receiptsBatched, plural(r.receiptsBatched, "receipt", "receipts"))

	return err
}

// runBatch saves one batch of the valid receipts that the audit record gained since the last batch.
// A receipt that is not valid is in no batch, and result says which one it was.
// It saves a batch when there are none.
func runBatch(settings batchSettings) (result batchResult, err error) {
	store, err := anchor.OpenStore(settings.batchDir)
	if err != nil {
		return batchResult{}, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()

	from, err := store.ReadTo()
	if err != nil {
		return batchResult{}, fmt.Errorf("finding where the newest batch was read up to: %w", err)
	}
	served, err := audit.ReadServed(settings.auditFile, from)
	if err != nil {
		return batchResult{}, err
	}

	result.receiptsRead = len(served.Receipts)
	result.malformedLines = served.Unreadable
	signed := make([]anchor.Signed, 0, len(served.Receipts))
	for i, made := range served.Receipts {
		// One receipt that is not valid must not keep every later receipt out of a batch.
		if verifyErr := made.Verify(); verifyErr != nil {
			result.rejected = append(result.rejected, rejection{err: verifyErr, index: i + 1})
			continue
		}
		one, fromErr := anchor.FromReceipt(made)
		if fromErr != nil {
			return batchResult{}, fmt.Errorf("building the batch: %w", fromErr)
		}
		signed = append(signed, one)
	}

	batch, err := anchor.NewBatch(rand.Reader, signed)
	if err != nil {
		return batchResult{}, fmt.Errorf("building the batch: %w", err)
	}
	result.receiptsBatched = batch.Len()
	if result.name, err = store.Add(batch, served.End); err != nil {
		return batchResult{}, err
	}

	return result, nil
}
