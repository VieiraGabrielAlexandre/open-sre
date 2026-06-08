package scanner_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

func TestScannerIgnoresDirectories(t *testing.T) {
	root := t.TempDir()

	// Create normal files
	writeFile(t, root, "main.go", "package main")
	writeFile(t, root, "go.mod", "module test\n\ngo 1.22")

	// Create ignored directories with files inside
	for _, dir := range []string{".git", "vendor", "node_modules", "dist", "build"} {
		d := filepath.Join(root, dir)
		require.NoError(t, os.MkdirAll(d, 0755))
		writeFile(t, d, "file.go", "package ignored")
	}

	s := scanner.New(root)
	require.NoError(t, s.Scan())

	// Should only see main.go and go.mod
	assert.Len(t, s.Files, 2)
	for _, f := range s.Files {
		assert.NotContains(t, f.RelPath, ".git")
		assert.NotContains(t, f.RelPath, "vendor")
		assert.NotContains(t, f.RelPath, "node_modules")
	}
}

func TestScannerFindByName(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "go.mod", "module test")
	writeFile(t, root, "main.go", "package main")

	s := scanner.New(root)
	require.NoError(t, s.Scan())

	files := s.FindByName("go.mod")
	require.Len(t, files, 1)
	assert.Equal(t, "go.mod", files[0].Name)
}

func TestScannerFindByExt(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "main.go", "package main")
	writeFile(t, root, "server.go", "package main")
	writeFile(t, root, "README.md", "# readme")

	s := scanner.New(root)
	require.NoError(t, s.Scan())

	goFiles := s.FindByExt(".go")
	assert.Len(t, goFiles, 2)

	mdFiles := s.FindByExt(".md")
	assert.Len(t, mdFiles, 1)
}

func TestScannerGrep(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "main.go", "package main\n\nfunc main() {}\n")
	writeFile(t, root, "server.go", "package main\n\nvar _ = \"package main is here\"\n")

	s := scanner.New(root)
	require.NoError(t, s.Scan())

	matches := s.Grep("package main")
	assert.Len(t, matches, 3) // main.go:1, server.go:1, server.go:3
}

func TestScannerSkipsLargeFiles(t *testing.T) {
	root := t.TempDir()
	// Create a file larger than maxFileSize
	large := make([]byte, 600*1024)
	for i := range large {
		large[i] = 'a'
	}
	require.NoError(t, os.WriteFile(filepath.Join(root, "large.go"), large, 0644))
	writeFile(t, root, "small.go", "package main")

	s := scanner.New(root)
	require.NoError(t, s.Scan())

	assert.Len(t, s.Files, 1)
	assert.Equal(t, "small.go", s.Files[0].Name)
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0644))
}
