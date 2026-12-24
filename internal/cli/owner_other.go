//go:build !unix

package cli

func actAsOwner(string) error { return nil }
