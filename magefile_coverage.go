//go:build mage

//nolint:forbidigo,wrapcheck
package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/magefile/mage/mg"
	"github.com/pkg/errors"
)

// coverageIgnoreMarker excludes an uncovered block from CoverageCheck: it goes in
// a trailing comment, with a reason, on the line where the block starts. The cover
// profile starts a block at its first statement, so the line above, which holds
// the brace opening it, counts too:
//
//	if _, err := rand.Read(b); err != nil { // coverage:ignore: crypto/rand doesn't fail
const coverageIgnoreMarker = "coverage:ignore:"

// coverageModulePrefix is the module path the cover profile names files by.
const coverageModulePrefix = "github.com/wrouesnel/gloauth/v3/"

// coverageBlock is one block of a cover profile.
type coverageBlock struct {
	file       string
	start, end int // lines
	statements int
	covered    bool
}

// CoverageCheck fails unless every statement in the merged cover profile (the
// coverage target's output) is covered, apart from blocks marked coverage:ignore.
// The project requires full test coverage.
func CoverageCheck() error {
	mg.SerialDeps(Coverage)
	blocks, err := readCoverProfile(constCoverFile)
	if err != nil {
		return err
	}
	return checkCoverage(blocks, os.ReadFile)
}

// readCoverProfile reads a cover profile, merging blocks that several packages'
// profiles report, where any covering it counts.
func readCoverProfile(path string) ([]coverageBlock, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	merged := map[string]*coverageBlock{}
	var order []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "mode:") || line == "" {
			continue
		}
		// name.go:line.col,line.col statements count
		pos, rest, ok := strings.Cut(line, " ")
		fields := strings.Fields(rest)
		colon := strings.LastIndex(pos, ":")
		if !ok || len(fields) != 2 || colon < 0 {
			return nil, errors.Errorf("%s: malformed line %q", path, line)
		}
		file, span := pos[:colon], pos[colon+1:]
		from, to, _ := strings.Cut(span, ",")
		startLine, _, _ := strings.Cut(from, ".")
		endLine, _, _ := strings.Cut(to, ".")
		start, err1 := strconv.Atoi(startLine)
		end, err2 := strconv.Atoi(endLine)
		statements, err3 := strconv.Atoi(fields[0])
		count, err4 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			return nil, errors.Errorf("%s: malformed line %q", path, line)
		}
		key := pos
		b, seen := merged[key]
		if !seen {
			b = &coverageBlock{file: file, start: start, end: end, statements: statements}
			merged[key] = b
			order = append(order, key)
		}
		b.covered = b.covered || count > 0
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	blocks := make([]coverageBlock, 0, len(order))
	for _, key := range order {
		blocks = append(blocks, *merged[key])
	}
	return blocks, nil
}

// checkCoverage reports the uncovered blocks not marked coverage:ignore, reading
// sources with readFile.
func checkCoverage(blocks []coverageBlock, readFile func(string) ([]byte, error)) error {
	sources := map[string][]string{}
	var total, covered, ignored int
	var missing []string
	for _, b := range blocks {
		total += b.statements
		if b.covered {
			covered += b.statements
			continue
		}
		path := filepath.Join(constModuleDir, strings.TrimPrefix(b.file, coverageModulePrefix))
		lines, ok := sources[path]
		if !ok {
			data, err := readFile(path)
			if err != nil {
				return errors.Wrapf(err, "reading %s for coverage:ignore markers", path)
			}
			lines = strings.Split(string(data), "\n")
			sources[path] = lines
		}
		if generated(lines) || marked(lines, b.start) || marked(lines, b.start-1) {
			ignored += b.statements
			continue
		}
		missing = append(missing, fmt.Sprintf("%s:%d-%d (%d statements)", path, b.start, b.end, b.statements))
	}
	sort.Strings(missing)
	fmt.Printf("Coverage: %d of %d statements covered, %d ignored\n", covered, total, ignored)
	if len(missing) > 0 {
		for _, m := range missing {
			fmt.Println("  not covered:", m)
		}
		return errors.Errorf("%d blocks aren't covered by tests", len(missing))
	}
	return nil
}

// generated reports whether a source file says it was generated, as go generate's
// mocks do: they aren't the project's code to test.
func generated(lines []string) bool {
	for _, line := range lines {
		if strings.HasPrefix(line, "package ") {
			return false
		}
		if strings.HasPrefix(line, "// Code generated ") && strings.HasSuffix(line, " DO NOT EDIT.") {
			return true
		}
	}
	return false
}

// marked reports whether the 1-based line carries a coverage:ignore marker.
func marked(lines []string, line int) bool {
	return line >= 1 && line <= len(lines) && strings.Contains(lines[line-1], coverageIgnoreMarker)
}
