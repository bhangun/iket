//go:build unix

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockCLIConfigFile(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_EX)
}

func unlockCLIConfigFile(file *os.File) {
	_ = unix.Flock(int(file.Fd()), unix.LOCK_UN)
}
