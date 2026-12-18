// Package source reads log records from files and log stores, read-only.
package source

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// File is one log file to scan.
type File struct {
	Path    string
	Service string // guessed from the file name
}

// ExpandPaths walks files and directories and returns the log files in them.
// Hidden directories and binary files are skipped.
func ExpandPaths(paths []string) ([]File, error) {
	var out []File
	for _, p := range paths {
		if p == "-" {
			out = append(out, File{Path: "-", Service: "stdin"})
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			out = append(out, File{Path: p, Service: ServiceFromPath(p)})
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := d.Name()
			if d.IsDir() {
				if path != p && strings.HasPrefix(name, ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || strings.HasPrefix(name, ".") {
				return nil
			}
			if !strings.HasSuffix(name, ".gz") && looksBinary(path) {
				return nil
			}
			out = append(out, File{Path: path, Service: ServiceFromPath(path)})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func looksBinary(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return true
	}
	defer f.Close()
	buf := make([]byte, 512)
	n, _ := f.Read(buf)
	return bytes.IndexByte(buf[:n], 0) >= 0
}

var (
	logExt     = regexp.MustCompile(`(?i)(\.(gz|log|json|jsonl|ndjson|txt|out|err))+$`)
	trailingTS = regexp.MustCompile(`[-_.]?\d[\d\-_.T:]*$`)
)

// ServiceFromPath guesses a service name: "payments-api-2026-12-01.log.gz" → "payments-api".
func ServiceFromPath(p string) string {
	base := filepath.Base(p)
	name := logExt.ReplaceAllString(base, "")
	name = trailingTS.ReplaceAllString(name, "")
	if name == "" || name == "app" || name == "log" || name == "logs" || name == "output" {
		dir := filepath.Base(filepath.Dir(p))
		if dir != "." && dir != "/" {
			return dir
		}
	}
	if name == "" {
		return base
	}
	return name
}

// MaxLineBytes is the longest line we read; longer lines are truncated.
const MaxLineBytes = 4 << 20

// ReadLines calls fn for every line of a (possibly gzip-compressed) file, up
// to limit lines (0 = no limit). Path "-" reads standard input.
func ReadLines(path string, limit int64, fn func(line []byte)) error {
	if path == "-" {
		return ReadLinesFrom(os.Stdin, false, limit, fn)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := ReadLinesFrom(f, strings.HasSuffix(path, ".gz"), limit, fn); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// ReadLinesFrom calls fn for every line read from r. Gzip input is detected
// from its magic bytes when gz is false.
func ReadLinesFrom(r io.Reader, gz bool, limit int64, fn func(line []byte)) error {
	br := bufio.NewReaderSize(r, 256<<10)
	if magic, _ := br.Peek(2); gz || len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer zr.Close()
		br = bufio.NewReaderSize(zr, 256<<10)
	}
	var n int64
	var long []byte
	for {
		chunk, isPrefix, err := br.ReadLine()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if isPrefix || long != nil {
			if len(long) < MaxLineBytes {
				long = append(long, chunk...)
			}
			if isPrefix {
				continue
			}
			chunk, long = long, nil
		}
		fn(chunk)
		n++
		if limit > 0 && n >= limit {
			return nil
		}
	}
}
