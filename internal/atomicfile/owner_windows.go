package atomicfile

import "os"

// SameOwner does nothing: a file gets its permissions from the folder.
func SameOwner(*os.File, os.FileInfo) error { return nil }
