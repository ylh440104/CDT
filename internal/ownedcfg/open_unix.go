//go:build unix

package ownedcfg

import (
	"os"
	"syscall"
)

// Check the descriptor after opening as well as the pathname before opening.
// Non-blocking open prevents a changed path to a FIFO from hanging here.
func openFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
