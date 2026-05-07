package gomemdump

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// MapEntry is a single /proc/<pid>/maps line, parsed.
type MapEntry struct {
	StartAddr uint64
	EndAddr   uint64
	Offset    uint64
	Perms     string
	Path      string
}

func (e MapEntry) size() uint64 { return e.EndAddr - e.StartAddr }
func (e MapEntry) isExec() bool { return strings.Contains(e.Perms, "x") }
func (e MapEntry) isAnon() bool {
	return strings.HasPrefix(e.Path, "[") || strings.HasPrefix(e.Path, "/memfd:")
}

func parseMaps(path string) ([]MapEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var entries []MapEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if e, ok := parseMapLine(sc.Text()); ok {
			entries = append(entries, e)
		}
	}
	return entries, sc.Err()
}

func parseMapLine(line string) (MapEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return MapEntry{}, false
	}
	lo, hi, found := strings.Cut(fields[0], "-")
	if !found {
		return MapEntry{}, false
	}
	start, err1 := strconv.ParseUint(lo, 16, 64)
	end, err2 := strconv.ParseUint(hi, 16, 64)
	offset, err3 := strconv.ParseUint(fields[2], 16, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return MapEntry{}, false
	}

	path := "[anon]"
	if len(fields) >= 6 {
		path = strings.TrimSuffix(strings.Join(fields[5:], " "), " (deleted)")
		path = strings.TrimSpace(path)
	}
	return MapEntry{start, end, offset, fields[1], path}, true
}

// mergeSegments combines contiguous segments that belong to the same mapped
// object (e.g. a library followed by its anonymous BSS/JIT extension).
func mergeSegments(entries []MapEntry) []MapEntry {
	if len(entries) == 0 {
		return nil
	}
	merged := make([]MapEntry, 0, len(entries))
	cur := entries[0]
	for _, next := range entries[1:] {
		if canMerge(cur, next) {
			if next.EndAddr > cur.EndAddr {
				cur.EndAddr = next.EndAddr
			}
		} else {
			merged = append(merged, cur)
			cur = next
		}
	}
	return append(merged, cur)
}

func canMerge(cur, next MapEntry) bool {
	if cur.Path == next.Path {
		return true
	}
	// Allow merging a trailing anonymous/memfd segment (e.g. BSS, JIT) into
	// the preceding named mapping, provided they are contiguous.
	return next.isAnon() &&
		next.StartAddr == cur.EndAddr &&
		!shouldSkip(next.Path, next.StartAddr, next.EndAddr)
}
