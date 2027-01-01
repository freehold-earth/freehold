package anchor

// syncDir does nothing and returns nil.
// NOTE: Windows cannot put a directory on disk through a handle, so the entries of dir may not be on disk.
func syncDir(string) error {
	return nil
}
