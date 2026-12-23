//go:build !windows

package openssh

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNativeSSHPathsKeepsSymlinkFromPath(t *testing.T) {
	originalArgs := argv
	t.Cleanup(func() { argv = originalArgs })
	runningPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	workingDirectory := t.TempDir()
	t.Chdir(workingDirectory)
	linkDirectory := t.TempDir()
	for _, directory := range []string{workingDirectory, linkDirectory} {
		if err := os.Symlink(runningPath, filepath.Join(directory, "flotte")); err != nil {
			t.Fatal(err)
		}
	}
	otherDirectory := t.TempDir()
	if err := os.WriteFile(filepath.Join(otherDirectory, "flotte"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	stablePath := filepath.Join(linkDirectory, "flotte")

	for _, test := range []struct {
		name       string
		invokedAs  string
		searchPath string
		want       string
	}{
		{name: "symlink in PATH", invokedAs: "flotte", searchPath: linkDirectory, want: stablePath},
		{name: "absolute invocation", invokedAs: stablePath, searchPath: otherDirectory, want: stablePath},
		{name: "other program in PATH", invokedAs: "flotte", searchPath: otherDirectory + string(os.PathListSeparator) + linkDirectory, want: runningPath},
		{name: "missing in PATH", invokedAs: "flotte", searchPath: t.TempDir(), want: runningPath},
		{name: "current directory in PATH", invokedAs: "flotte", searchPath: ".", want: runningPath},
		{name: "empty PATH entry", invokedAs: "flotte", searchPath: string(os.PathListSeparator) + linkDirectory, want: runningPath},
		{name: "relative invocation", invokedAs: "./flotte", searchPath: linkDirectory, want: runningPath},
	} {
		t.Run(test.name, func(t *testing.T) {
			argv = []string{test.invokedAs}
			t.Setenv("PATH", test.searchPath)
			paths, err := nativeSSHPaths()
			if err != nil {
				t.Fatal(err)
			}
			if paths.executablePath != test.want {
				t.Fatalf("executable path = %q, want %q", paths.executablePath, test.want)
			}
		})
	}
}
