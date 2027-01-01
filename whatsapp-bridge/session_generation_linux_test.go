//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func mkfifo(path string) error { return syscall.Mkfifo(path, 0o600) }

func generationRoot(t *testing.T) (string, *os.Root) {
	t.Helper()
	dir := privateDir(t)
	return dir, openRoot(t, dir)
}

func TestSessionGenerationStartsAtOneAndIncrements(t *testing.T) {
	dir, root := generationRoot(t)
	for want := uint64(1); want <= 3; want++ {
		got, err := advanceSessionGeneration(root)
		if err != nil || got != want {
			t.Fatalf("advance: %d %v, want %d", got, err, want)
		}
	}
	data, _ := os.ReadFile(filepath.Join(dir, sessionGenerationName))
	if string(data) != "whatsapp-mcp-session-generation 1 3\n" {
		t.Fatalf("content %q", data)
	}
	fi, _ := os.Lstat(filepath.Join(dir, sessionGenerationName))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temporary files left: %d entries", len(entries))
	}
}

func TestSessionGenerationRefusesUnsafeOrInvalidCounters(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"garbage":      func(t *testing.T, dir string) { writeFile(t, filepath.Join(dir, sessionGenerationName), []byte("7\n")) },
		"leading zero": func(t *testing.T, dir string) { writeGen(t, dir, "07\n") },
		"no newline":   func(t *testing.T, dir string) { writeGen(t, dir, "7") },
		"negative":     func(t *testing.T, dir string) { writeGen(t, dir, "-1\n") },
		"out of range": func(t *testing.T, dir string) { writeGen(t, dir, "4611686018427387904\n") },
		"too large":    func(t *testing.T, dir string) { writeGen(t, dir, "1\n"+strings.Repeat(" ", 80)) },
		"other version": func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, sessionGenerationName), []byte("whatsapp-mcp-session-generation 2 1\n"))
		},
		"symlink": func(t *testing.T, dir string) {
			writeGen(t, dir, "1\n")
			os.Rename(filepath.Join(dir, sessionGenerationName), filepath.Join(dir, "real"))
			os.Symlink("real", filepath.Join(dir, sessionGenerationName))
		},
		"hard link": func(t *testing.T, dir string) {
			writeGen(t, dir, "1\n")
			os.Link(filepath.Join(dir, sessionGenerationName), filepath.Join(dir, "second"))
		},
		"open mode": func(t *testing.T, dir string) {
			writeGen(t, dir, "1\n")
			os.Chmod(filepath.Join(dir, sessionGenerationName), 0o644)
		},
		"directory": func(t *testing.T, dir string) { os.Mkdir(filepath.Join(dir, sessionGenerationName), 0o700) },
		"fifo":      func(t *testing.T, dir string) { mkfifo(filepath.Join(dir, sessionGenerationName)) },
		"leftover temporary file": func(t *testing.T, dir string) {
			writeGen(t, dir, "1\n")
			writeFile(t, filepath.Join(dir, "."+sessionGenerationName+"-0123456789abcdef.tmp"), []byte("x"))
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			dir, root := generationRoot(t)
			setup(t, dir)
			before := dirState(t, dir)
			if n, err := advanceSessionGeneration(root); err == nil {
				t.Fatalf("accepted (%d)", n)
			}
			if after := dirState(t, dir); len(after) != len(before) {
				t.Fatal("a refused counter was changed or a file was left")
			} else {
				for k, v := range before {
					if after[k] != v {
						t.Fatal("a refused counter was changed")
					}
				}
			}
		})
	}
}

func TestSessionGenerationLastValue(t *testing.T) {
	dir, root := generationRoot(t)
	writeGen(t, dir, "4611686018427387903\n")
	if _, err := advanceSessionGeneration(root); err == nil {
		t.Fatal("the counter may not reach 2^62")
	}
	writeGen(t, dir, "4611686018427387902\n")
	if n, err := advanceSessionGeneration(root); err != nil || n != 4611686018427387903 {
		t.Fatalf("%d %v", n, err)
	}
}

func writeGen(t *testing.T, dir, value string) {
	t.Helper()
	writeFile(t, filepath.Join(dir, sessionGenerationName), []byte(sessionGenerationPrefix+value))
}
