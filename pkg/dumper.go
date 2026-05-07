package gomemdump

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"gomemdump/internal/logger"
)

// DumpMem is the main entry point. It freezes the target process, parses its
// memory map, and dumps relevant segments to disk.
func DumpMem(pid int, opts Options) {
	pkgName := resolvePackageName(pid)

	freeze(pid)
	defer thaw(pid)

	outDir := mustMakeOutputDir(pkgName, pid)
	logger.Info("target resolved", "pkg", pkgName, "pid", pid, "output_dir", outDir)

	mapsPath := fmt.Sprintf("/proc/%d/maps", pid)
	if err := copyFile(mapsPath, filepath.Join(outDir, "maps.txt")); err != nil {
		logger.Warn("maps copy failed", "maps_path", mapsPath, "error", err)
	}

	entries, err := parseMaps(mapsPath)
	if err != nil {
		logger.Error("maps parse failed", "maps_path", mapsPath, "error", err)
		return
	}

	jobs := filterSegments(mergeSegments(entries), pkgName, opts)
	logger.Info("segments selected", "segments", len(jobs))

	dumpAll(pid, jobs, outDir)
	logger.Info("dump complete", "pkg", pkgName, "pid", pid, "segments", len(jobs))
}

// ── Process control ──────────────────────────────────────────────────────────

func freeze(pid int) {
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		logger.Warn("sigstop failed", "pid", pid, "error", err)
	}
}

func thaw(pid int) {
	if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
		logger.Warn("sigcont failed", "pid", pid, "error", err)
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
	logger.Error("output dir create failed", "pkg", pkgName, "pid", pid, "candidates", strings.Join(candidates, ","))
	os.Exit(1)
	return ""
}

// ── Package name resolution ──────────────────────────────────────────────────

func resolvePackageName(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		logger.Warn("cmdline read failed", "pid", pid, "error", err)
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

// ── File & byte-size utilities ───────────────────────────────────────────────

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

// ToByteSize renders a byte count as a short human string (e.g. "532 kB").
func ToByteSize(size uint64) string {
	if size == 0 {
		return "0 B"
	}
	units := []string{"B", "kB", "MB", "GB", "TB"}
	i := math.Floor(math.Log(float64(size)) / math.Log(1024))
	if int(i) >= len(units) {
		i = float64(len(units) - 1)
	}
	value := float64(size) / math.Pow(1024, i)
	formatted := strconv.FormatFloat(value, 'f', 2, 64)
	val, _ := strconv.ParseFloat(formatted, 64)
	return fmt.Sprintf("%g %s", val, units[int(i)])
}
