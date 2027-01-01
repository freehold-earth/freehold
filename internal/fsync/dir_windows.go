package fsync

// Dir does nothing and returns nil.
// NOTE: Windows cannot put a directory on disk through a handle, so the entries of dir may not be on disk.
func Dir(string) error {
	return nil
}
