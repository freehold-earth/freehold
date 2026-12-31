// Package anchor builds and checks the evidence that a terms receipt existed by a given Cardano block.
// The protocol is spec/protocols/audit-anchor.md.
//
// An operator places a day's receipts in a batch, whose root it writes to Cardano in a transaction's metadata.
// A proof shows that one receipt is under the root that one transaction carries.
//
// NewBatch builds a batch.
// Batch.Record is what the transaction carries, and Batch.Proof is the proof for one receipt.
// Batch.Save keeps a batch on disk, and Load reads it back.
// A Store keeps the batches of an operator in one directory, in the order they were made.
// Check checks a proof against a receipt.
//
// The package reads no chain.
package anchor
