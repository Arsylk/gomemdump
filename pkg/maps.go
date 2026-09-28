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
	if err1 != nil || err2 != nil || err3 != nil || end <= start {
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
// file with contiguous file offsets. Anonymous allocations stay separate.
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
			// Preserve executable permissions when the first mapping is read-only.
			if next.isExec() && !cur.isExec() {
				cur.Perms = next.Perms
			}
		} else {
			merged = append(merged, cur)
			cur = next
		}
	}
	return append(merged, cur)
}

func canMerge(cur, next MapEntry) bool {
	if next.StartAddr != cur.EndAddr || cur.Path != next.Path {
		return false
	}
	// Anonymous names are not object identities. In particular, consecutive
	// unnamed allocations and memfd mappings can belong to different objects.
	if cur.isAnon() {
		return false
	}
	if next.Offset != cur.Offset+cur.size() {
		return false
	}
	if strings.HasSuffix(cur.Path, ".apk") {
		curEntry, err := resolveZipMapping(cur.Path, int64(cur.Offset))
		if err != nil {
			return false
		}
		nextEntry, err := resolveZipMapping(next.Path, int64(next.Offset))
		return err == nil && curEntry.Offset == nextEntry.Offset
	}
	return true
}
