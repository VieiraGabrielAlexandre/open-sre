package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const maxFileSize = 512 * 1024 // 512 KB

var ignoredDirs = map[string]bool{
	".git":         true,
	"vendor":       true,
	"node_modules": true,
	"dist":         true,
	"build":        true,
	"coverage":     true,
	".next":        true,
	"target":       true,
	".cache":       true,
	"__pycache__":  true,
}

// File holds metadata and text content for a scanned file.
type File struct {
	Path    string
	RelPath string
	Name    string
	Ext     string
	Content string
	Lines   []string
}

// Scanner walks a directory tree and collects text files.
type Scanner struct {
	Root  string
	Files []*File
}

// New creates a Scanner rooted at path.
func New(root string) *Scanner {
	return &Scanner{Root: root}
}

// Scan walks the directory tree and populates Files.
func (s *Scanner) Scan() error {
	return filepath.Walk(s.Root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if ignoredDirs[info.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if info.Size() > maxFileSize {
			return nil
		}
		rel, _ := filepath.Rel(s.Root, path)
		f := &File{
			Path:    path,
			RelPath: rel,
			Name:    info.Name(),
			Ext:     strings.ToLower(filepath.Ext(info.Name())),
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if !utf8.Valid(data) {
			return nil
		}
		f.Content = string(data)
		f.Lines = strings.Split(f.Content, "\n")
		s.Files = append(s.Files, f)
		return nil
	})
}

// FindByName returns all files whose name matches (case-insensitive).
func (s *Scanner) FindByName(name string) []*File {
	var out []*File
	lower := strings.ToLower(name)
	for _, f := range s.Files {
		if strings.ToLower(f.Name) == lower {
			out = append(out, f)
		}
	}
	return out
}

// FindByExt returns all files with the given extension (e.g. ".go").
func (s *Scanner) FindByExt(ext string) []*File {
	var out []*File
	lower := strings.ToLower(ext)
	for _, f := range s.Files {
		if f.Ext == lower {
			out = append(out, f)
		}
	}
	return out
}

// FindByPattern returns files whose relative path matches the glob pattern.
func (s *Scanner) FindByPattern(pattern string) []*File {
	var out []*File
	for _, f := range s.Files {
		matched, err := filepath.Match(pattern, f.RelPath)
		if err == nil && matched {
			out = append(out, f)
		}
		// Also match basename
		matched2, err2 := filepath.Match(pattern, f.Name)
		if err2 == nil && matched2 {
			out = append(out, f)
		}
	}
	return out
}

// ContainsAny returns all files containing at least one of the given strings.
func (s *Scanner) ContainsAny(files []*File, needles ...string) []*File {
	var out []*File
	for _, f := range files {
		for _, n := range needles {
			if strings.Contains(f.Content, n) {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// GrepLine searches all files for lines containing needle and returns (file, lineNum, line).
type Match struct {
	File    *File
	LineNum int
	Line    string
}

// Grep searches for needle across all scanned files.
func (s *Scanner) Grep(needle string) []Match {
	var out []Match
	for _, f := range s.Files {
		for i, line := range f.Lines {
			if strings.Contains(line, needle) {
				out = append(out, Match{File: f, LineNum: i + 1, Line: strings.TrimSpace(line)})
			}
		}
	}
	return out
}

// GrepIn searches for needle only within the given file list.
func (s *Scanner) GrepIn(files []*File, needle string) []Match {
	var out []Match
	for _, f := range files {
		for i, line := range f.Lines {
			if strings.Contains(line, needle) {
				out = append(out, Match{File: f, LineNum: i + 1, Line: strings.TrimSpace(line)})
			}
		}
	}
	return out
}
