package gomemdump

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"gomemdump/internal/logger"
)

func dumpAll(ctx context.Context, pid int, jobs []MapEntry, outDir string) error {
	var mu sync.Mutex
	var failures []error
	var wg sync.WaitGroup
	sem := make(chan struct{}, DumpWorkers)
	for _, job := range jobs {
		if ctx.Err() != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return errors.Join(append(failures, ctx.Err())...)
		}
		wg.Add(1)
		go func(j MapEntry) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := dumpSegment(ctx, pid, j, outDir); err != nil {
				logger.Warn("segment dump failed", "path", j.Path, "start_addr", j.StartAddr, "error", err)
				mu.Lock()
				failures = append(failures, fmt.Errorf("%s at %#x: %w", j.Path, j.StartAddr, err))
				mu.Unlock()
			}
		}(job)
	}
	wg.Wait()
	return errors.Join(append(failures, ctx.Err())...)
}

func dumpSegment(ctx context.Context, pid int, job MapEntry, outDir string) error {
	displayName, baseName := resolveDisplayName(job)
	if displayName == "" {
		return nil // explicitly skipped (e.g. META-INF)
	}
	if strings.HasSuffix(job.Path, ".apk") {
		entry, err := resolveZipMapping(job.Path, int64(job.Offset))
		if err == nil && isDexArtifact(entry.Name) {
			// mmap starts at a page boundary before the ZIP entry's data.
			// Strip the ZIP header/padding and trailing page bytes so the
			// dumped DEX starts with its own header and has its exact size.
			job, err = trimDexMapping(job, entry)
			if err != nil {
				return err
			}
		}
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
	complete := false
	defer func() {
		if !complete {
			out.Close()
			os.Remove(dumpPath)
		}
	}()

	if err := readMemToContext(ctx, mem, out, job.StartAddr, job.size()); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	complete = true
	return nil
}

func trimDexMapping(job MapEntry, entry zipMapping) (MapEntry, error) {
	start := uint64(entry.Offset)
	if job.Offset > start || start-job.Offset > job.size() || entry.Size > job.size()-(start-job.Offset) {
		return MapEntry{}, fmt.Errorf("mapping contains only part of %s", entry.Name)
	}
	job.StartAddr += start - job.Offset
	job.EndAddr = job.StartAddr + entry.Size
	job.Offset = start
	return job, nil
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
	return readMemToContext(context.Background(), mem, w, addr, size)
}

func readMemToContext(ctx context.Context, mem io.ReaderAt, w io.Writer, addr, size uint64) error {
	if size == 0 {
		return ctx.Err()
	}
	if !IsInMemRange(addr, addr+size) || addr+size < addr {
		return fmt.Errorf("invalid memory range %#x + %#x", addr, size)
	}
	buf := make([]byte, ReadBufSize)
	pageSize := uint64(os.Getpagesize())
	var done, unreadable uint64
	for done < size {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := min(size-done, uint64(len(buf)))
		n, err := mem.ReadAt(buf[:chunk], int64(addr+done))
		if n > 0 {
			if err := writeFull(w, buf[:n]); err != nil {
				return err
			}
			done += uint64(n)
		}
		if err == nil {
			if n == 0 {
				return io.ErrNoProgress
			}
			continue
		}
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		if !errors.Is(err, syscall.EIO) && !errors.Is(err, syscall.EFAULT) {
			return err
		}
		// Skip only the faulting page, then retry. A large read may straddle
		// a hole followed by readable memory that must still be recovered.
		zeros := min(size-done, pageSize-(addr+done)%pageSize)
		if err := zeroFill(w, int64(zeros)); err != nil {
			return err
		}
		done += zeros
		unreadable += zeros
	}
	if unreadable == size && size > 0 {
		return fmt.Errorf("entire mapping is unreadable")
	}
	if unreadable > 0 {
		logger.Warn("unreadable pages zero-filled", "start_addr", addr, "size", ToByteSize(unreadable))
	}
	return nil
}

func writeFull(w io.Writer, data []byte) error {
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func zeroFill(w io.Writer, n int64) error {
	buf := make([]byte, 4096)
	for n > 0 {
		toWrite := min(n, int64(len(buf)))
		if err := writeFull(w, buf[:toWrite]); err != nil {
			return err
		}
		n -= toWrite
	}
	return nil
}

// zipMapping describes an uncompressed ZIP entry that can be mapped directly.
type zipMapping struct {
	Name   string
	Offset int64
	Size   uint64
}

func resolveZipEntry(apkPath string, targetOffset int64) (string, error) {
	entry, err := resolveZipMapping(apkPath, targetOffset)
	return entry.Name, err
}

// resolveZipMapping accounts for mmap rounding the entry's data offset down
// to a page boundary. Prefer entries starting on that page over a previous
// entry's tail, since ZIP entries can share a boundary page.
func resolveZipMapping(apkPath string, targetOffset int64) (zipMapping, error) {
	r, err := zip.OpenReader(apkPath)
	if err != nil {
		return zipMapping{}, err
	}
	defer r.Close()

	var best zipMapping
	pageSize := int64(os.Getpagesize())
	bestStartsHere := false
	for _, f := range r.File {
		off, err := f.DataOffset()
		if err != nil || f.Method != zip.Store || f.CompressedSize64 == 0 {
			continue
		}
		pageStart := off - off%pageSize
		if targetOffset < pageStart || targetOffset >= off+int64(f.CompressedSize64) {
			continue
		}
		startsHere := targetOffset == pageStart
		if best.Name == "" || startsHere && !bestStartsHere ||
			startsHere == bestStartsHere && off > best.Offset {
			best = zipMapping{f.Name, off, f.CompressedSize64}
			bestStartsHere = startsHere
		}
	}
	if best.Name == "" {
		return zipMapping{}, fmt.Errorf("no zip entry found for offset %d", targetOffset)
	}
	return best, nil
}
