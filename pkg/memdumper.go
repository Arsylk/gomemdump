package gomemdump

import (
	"archive/zip"
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// DumpMem is the main entry point. It freezes the target process, parses its
// memory map, and dumps relevant segments to disk.
func DumpMem(pid int, libFilter string) {
	pkgName := resolvePackageName(pid)

	freeze(pid)
	defer thaw(pid)

	outDir := mustMakeOutputDir(pkgName, pid)
	fmt.Printf("[+] Target: %s (PID: %d)\n[+] Output: %s\n", pkgName, pid, outDir)

	mapsPath := fmt.Sprintf("/proc/%d/maps", pid)
	if err := copyFile(mapsPath, filepath.Join(outDir, "maps.txt")); err != nil {
		fmt.Printf("[-] Warning: could not save maps file: %v\n", err)
	}

	entries, err := parseMaps(mapsPath)
	if err != nil {
		fmt.Printf("[-] Error parsing maps: %v\n", err)
		return
	}

	jobs := filterSegments(mergeSegments(entries), pkgName, libFilter)
	fmt.Printf("[+] Segments to dump: %d\n", len(jobs))

	dumpAll(pid, jobs, outDir)
	fmt.Println("------------------------------------------\n[+] Done.")
}

// ── Process control ──────────────────────────────────────────────────────────

func freeze(pid int) {
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		fmt.Printf("[-] Warning: SIGSTOP failed: %v\n", err)
	}
}

func thaw(pid int) {
	if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
		fmt.Printf("[-] Warning: SIGCONT failed: %v\n", err)
	}
}

// ── Output directory ─────────────────────────────────────────────────────────

func mustMakeOutputDir(pkgName string, pid int) string {
	cwd, _ := os.Getwd()
	candidates := []string{
		fmt.Sprintf("/data/data/%s/dump_%d", pkgName, pid),
		fmt.Sprintf("/data/local/tmp/dump_%d_%s", pid, pkgName),
		filepath.Join(cwd, fmt.Sprintf("dump_%d_%s", pid, pkgName)),
	}
	for _, d := range candidates {
		if err := os.MkdirAll(d, 0o777); err == nil {
			return d
		}
	}
	fmt.Fprintln(os.Stderr, "[-] Fatal: could not create output directory")
	os.Exit(1)
	return ""
}

// ── Package name resolution ──────────────────────────────────────────────────

func resolvePackageName(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		fmt.Printf("[-] Warning: could not read cmdline: %v — using pid_%d\n", err, pid)
		return fmt.Sprintf("pid_%d", pid)
	}
	// cmdline args are NUL-separated; take the first one.
	name := string(bytes.SplitN(data, []byte{0}, 2)[0])
	// Strip service suffix: com.app:service → com.app
	if idx := strings.IndexByte(name, ':'); idx != -1 {
		name = name[:idx]
	}
	return name
}

// ── Maps parsing ─────────────────────────────────────────────────────────────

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

// ── Segment merging ──────────────────────────────────────────────────────────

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

// ── Segment filtering ────────────────────────────────────────────────────────

// filterSegments returns only the segments worth dumping.
func filterSegments(entries []MapEntry, pkgName, libFilter string) []MapEntry {
	// Skip everything before the first executable segment belonging to the app.
	started := false
	var out []MapEntry

	for _, e := range entries {
		if !started {
			if strings.Contains(e.Path, pkgName) && e.isExec() {
				started = true
			} else {
				continue
			}
		}
		if !shouldDump(e, pkgName) {
			continue
		}
		if libFilter != "" && !strings.Contains(e.Path, libFilter) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func shouldDump(e MapEntry, pkgName string) bool {
	if e.size() >= MaxDumpSize {
		return false
	}
	if shouldSkip(e.Path, e.StartAddr, e.EndAddr) {
		return false
	}
	if e.isAnon() {
		return e.isExec()
	}
	// File-backed: must live in /data and belong to the app.
	if !strings.HasPrefix(e.Path, "/data/data/") && !strings.HasPrefix(e.Path, "/data/app/") && !strings.HasPrefix(e.Path, "/data/user/") {
		return false
	}
	if !strings.Contains(e.Path, pkgName) {
		return false
	}
	// Skip APK files mapped from offset 0 (the central directory / raw zip).
	if strings.HasSuffix(e.Path, ".apk") && e.Offset == 0 {
		return false
	}
	return e.isExec()
}

// shouldSkip returns true for segments that are never useful to dump.
func shouldSkip(path string, start, end uint64) bool {
	p := strings.ToLower(path)
	switch {
	case p == "[vdso]", p == "[vvar]", p == "[vectors]":
		return true
	case strings.HasSuffix(p, ".oat"), strings.HasSuffix(p, ".odex"),
		strings.HasSuffix(p, ".vdex"), strings.HasSuffix(p, ".art"):
		return true
	case strings.HasPrefix(p, "/system/"), strings.HasPrefix(p, "/dev/"):
		return true
	case strings.Contains(p, ":dalvik-"), strings.Contains(p, "stack_depot"),
		strings.Contains(p, "/resources.arsc"), strings.Contains(p, "jit-zygote-cache"):
		return true
	}
	return !IsInMemRange(start, end)
}

// ── Dumping ──────────────────────────────────────────────────────────────────

func dumpAll(pid int, jobs []MapEntry, outDir string) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, DumpWorkers)
	for _, job := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(j MapEntry) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := dumpSegment(pid, j, outDir); err != nil {
				fmt.Printf("[-] Failed to dump %s: %v\n", j.Path, err)
			}
		}(job)
	}
	wg.Wait()
}

func dumpSegment(pid int, job MapEntry, outDir string) error {
	displayName, baseName := resolveDisplayName(job)
	if displayName == "" {
		return nil // explicitly skipped (e.g. META-INF)
	}

	dumpPath := filepath.Join(outDir, fmt.Sprintf("%s_0x%x", sanitizeFilename(baseName), job.StartAddr))
	fmt.Printf("[+] Dumping: %s (%x-%x) %s\n", displayName, job.StartAddr, job.EndAddr, ToByteSize(job.size()))

	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return err
	}
	defer mem.Close()

	out, err := os.Create(dumpPath)
	if err != nil {
		return err
	}
	defer out.Close()

	return readMemTo(mem, out, job.StartAddr, job.size())
}

// resolveDisplayName derives a human-readable name and base filename for a
// segment. Returns ("", "") to signal the segment should be skipped.
func resolveDisplayName(job MapEntry) (display, base string) {
	base = filepath.Base(job.Path)
	display = job.Path

	if job.Offset == 0 {
		return display, base
	}
	name, err := resolveZipEntry(job.Path, int64(job.Offset))
	if err != nil || name == "" {
		return display, base
	}
	if strings.HasPrefix(name, "META-INF/") || strings.Contains(name, "MANIFEST.MF") {
		return "", "" // skip
	}
	return fmt.Sprintf("%s!/%s", job.Path, name), filepath.Base(name)
}

// readMemTo copies `size` bytes from /proc/pid/mem at `addr` into w,
// zero-filling unreadable regions rather than aborting.
func readMemTo(mem io.ReaderAt, w io.Writer, addr, size uint64) error {
	buf := make([]byte, ReadBufSize)
	var done uint64
	for done < size {
		chunk := min(size-done, uint64(len(buf)))
		n, err := mem.ReadAt(buf[:chunk], int64(addr+done))
		if n > 0 {
			if _, wErr := w.Write(buf[:n]); wErr != nil {
				return wErr
			}
			done += uint64(n)
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			// Unreadable region — zero-fill and continue.
			zeros := chunk - uint64(n)
			if err2 := zeroFill(w, int64(zeros)); err2 != nil {
				return err2
			}
			done += zeros
		}
	}
	return nil
}

func zeroFill(w io.Writer, n int64) error {
	buf := make([]byte, 4096)
	for n > 0 {
		toWrite := min(n, int64(len(buf)))
		if _, err := w.Write(buf[:toWrite]); err != nil {
			return err
		}
		n -= toWrite
	}
	return nil
}

// ── ZIP offset resolution ────────────────────────────────────────────────────

// resolveZipEntry returns the name of the ZIP entry whose data starts at or
// just before targetOffset (best match).
func resolveZipEntry(apkPath string, targetOffset int64) (string, error) {
	r, err := zip.OpenReader(apkPath)
	if err != nil {
		return "", err
	}
	defer r.Close()

	var best string
	var bestOff int64 = -1
	for _, f := range r.File {
		off, err := f.DataOffset()
		if err != nil {
			continue
		}
		if off <= targetOffset && off > bestOff {
			bestOff, best = off, f.Name
		}
	}
	if best == "" {
		return "", fmt.Errorf("no zip entry found for offset %d", targetOffset)
	}
	return best, nil
}

// ── Utilities ────────────────────────────────────────────────────────────────

var unsafeChars = regexp.MustCompile(`[^a-zA-Z0-9_\-\.]`)

func sanitizeFilename(name string) string {
	safe := unsafeChars.ReplaceAllString(strings.ReplaceAll(name, "/", "_"), "_")
	return strings.Trim(safe, "_")
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}
