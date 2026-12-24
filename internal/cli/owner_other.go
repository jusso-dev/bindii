//go:build !unix

package cli

func actAsOwner(*globalOptions, string) error { return nil }
