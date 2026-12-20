//go:build windows

package scenario

import "errors"

func mkfifo(string) error { return errors.New("no FIFOs on Windows") }
