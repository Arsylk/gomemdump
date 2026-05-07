package gomemdump

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gomemdump/internal/logger"
)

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
				logger.Warn("segment dump failed", "path", j.Path, "start_addr", j.StartAddr, "error", err)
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
	logger.Info("dumping segment",
		"name", displayName,
		"start_addr", job.StartAddr,
		"end_addr", job.EndAddr,
		"size", ToByteSize(job.size()),
	)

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
