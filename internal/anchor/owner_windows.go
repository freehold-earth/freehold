package anchor

// checkOwnerOnly does nothing and returns nil.
// NOTE: Windows does not keep permission bits, so another account may be able to change dir.
func checkOwnerOnly(string) error {
	return nil
}
