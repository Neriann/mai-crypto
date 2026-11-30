package rijndaeldemo

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestDemoSections(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"GF", func() error { return runGF(io.Discard) }},
		{"Matrix1KiB", func() error { return runMatrix(io.Discard, 1024) }},
		{"All30Moduli", func() error { return runModuli(io.Discard) }},
		{"RoundKeyReuse", func() error { return runReuse(io.Discard) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFiles(t *testing.T) {
	root := filepath.Join("..", "..", "testdata")
	for _, name := range fileNames {
		t.Run(name, func(t *testing.T) {
			if testing.Short() && name != "text.txt" && name != "test.cpp" && name != "empty.txt" {
				t.Skip("large file demonstration")
			}
			if _, err := os.Stat(filepath.Join(root, name)); os.IsNotExist(err) {
				t.Skip("testdata fixture absent")
			} else if err != nil {
				t.Fatal(err)
			}
			if err := runFiles(io.Discard, root, []string{name}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
