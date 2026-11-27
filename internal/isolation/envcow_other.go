//go:build !darwin

package isolation

import "errors"

type fileIDs struct {
	Dev   uint64
	Ino   uint64
	Nlink uint64
}

var errUnsupportedPlatform = errors.New("APFS clonefile requires darwin")

func platformClonefile(src, dst string) error {
	return errUnsupportedPlatform
}

func platformStatIDs(path string) (fileIDs, error) {
	return fileIDs{}, errUnsupportedPlatform
}
