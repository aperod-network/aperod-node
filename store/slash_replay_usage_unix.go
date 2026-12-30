//go:build unix

package store

import (
	"io/fs"
	"syscall"
)

type fileIdentity struct{ dev, ino uint64 }

func identifyFile(info fs.FileInfo) (fileIdentity, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileIdentity{}, false
	}
	return fileIdentity{dev: uint64(stat.Dev), ino: uint64(stat.Ino)}, true // #nosec G115 -- identity only
}
