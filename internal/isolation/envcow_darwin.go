//go:build darwin

package isolation

import "golang.org/x/sys/unix"

type fileIDs struct {
	Dev   uint64
	Ino   uint64
	Nlink uint64
}

func platformClonefile(src, dst string) error {
	return unix.Clonefile(src, dst, unix.CLONE_NOFOLLOW)
}

func platformStatIDs(path string) (fileIDs, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return fileIDs{}, err
	}
	return fileIDs{
		Dev:   uint64(st.Dev),
		Ino:   uint64(st.Ino),
		Nlink: uint64(st.Nlink),
	}, nil
}
