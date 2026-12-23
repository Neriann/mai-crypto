// Package storage implements filesystem steps used by the publication protocol.
package storage

import "os"

func SyncDirectory(root *os.Root, name string) error {
	dir, err := root.Open(name)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Stage renames the upload body to its recovery witness and persists the rename.
func Stage(root *os.Root, directory, body, witness string) error {
	if err := root.Rename(body, witness); err != nil {
		return err
	}
	return SyncDirectory(root, directory)
}
