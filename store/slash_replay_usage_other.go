//go:build !unix

package store

import "io/fs"

type fileIdentity struct{}

// Without inode identity every link is counted, which only over-estimates.
func identifyFile(fs.FileInfo) (fileIdentity, bool) { return fileIdentity{}, false }
