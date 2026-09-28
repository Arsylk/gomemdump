package gomemdump

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

type holeReader struct {
	data       []byte
	hole, page int
}

func (r holeReader) ReadAt(p []byte, off int64) (int, error) {
	if int(off) >= r.hole && int(off) < r.hole+r.page {
		return 0, syscall.EIO
	}
	end := min(int(off)+len(p), len(r.data))
	if int(off) < r.hole && end > r.hole {
		return copy(p, r.data[int(off):r.hole]), syscall.EIO
	}
	n := copy(p, r.data[int(off):end])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func TestReadMemRecoversAfterHole(t *testing.T) {
	page := os.Getpagesize()
	data := bytes.Repeat([]byte{0x7f}, page*3)
	var out bytes.Buffer
	if err := readMemTo(holeReader{data, page, page}, &out, 0, uint64(len(data))); err != nil {
		t.Fatal(err)
	}
	want := append(append(bytes.Repeat([]byte{0x7f}, page), make([]byte, page)...), bytes.Repeat([]byte{0x7f}, page)...)
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatal("lost readable bytes after the faulting page")
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestReadMemReportsTruncationAndWriteErrors(t *testing.T) {
	if err := readMemTo(bytes.NewReader([]byte("abc")), io.Discard, 0, 4); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got %v", err)
	}
	if err := readMemTo(bytes.NewReader([]byte("abc")), shortWriter{}, 0, 3); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("got %v", err)
	}
}

func TestZipMappingPageRounding(t *testing.T) {
	path := filepath.Join(t.TempDir(), "base.apk")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(f)
	for _, entry := range []struct {
		name string
		size int
	}{{"classes.dex", os.Getpagesize() * 2}, {"classes2.dex", os.Getpagesize() * 2}} {
		w, err := z.CreateHeader(&zip.FileHeader{Name: entry.name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(make([]byte, entry.size)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	off, err := r.File[1].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	pageStart := off - off%int64(os.Getpagesize())
	got, err := resolveZipMapping(path, pageStart)
	if err != nil || got.Name != "classes2.dex" || got.Offset != off {
		t.Fatalf("wrong page-rounded entry: %+v, %v", got, err)
	}
	if _, err := resolveZipMapping(path, off+int64(got.Size)+4096); err == nil {
		t.Fatal("matched a ZIP entry past its data")
	}
	// Both virtual addresses and file offsets are contiguous, but the
	// mappings refer to different DEX entries and must remain separate.
	first := MapEntry{0x1000, 0x1000 + uint64(pageStart), 0, "r--p", path}
	second := MapEntry{first.EndAddr, first.EndAddr + uint64(os.Getpagesize()), uint64(pageStart), "r--p", path}
	if len(mergeSegments([]MapEntry{first, second})) != 2 {
		t.Fatal("merged distinct APK entries")
	}
}

func TestTrimDexMappingRejectsPartialEntry(t *testing.T) {
	entry := zipMapping{"classes.dex", 0x1100, 0x1000}
	job := MapEntry{0x8000, 0xb000, 0x1000, "r--p", "base.apk"}
	got, err := trimDexMapping(job, entry)
	if err != nil || got.StartAddr != 0x8100 || got.EndAddr != 0x9100 || got.Offset != 0x1100 {
		t.Fatalf("incorrect DEX bounds: %+v, %v", got, err)
	}
	for _, partial := range []MapEntry{
		{0x8000, 0x9000, 0x1000, "r--p", "base.apk"},
		{0x8000, 0xb000, 0x2000, "r--p", "base.apk"},
	} {
		if _, err := trimDexMapping(partial, entry); err == nil {
			t.Fatalf("accepted partial entry: %+v", partial)
		}
	}
}

func TestCanceledReadDoesNotWrite(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	err := readMemToContext(ctx, bytes.NewReader([]byte("abc")), &out, 0, 3)
	if !errors.Is(err, context.Canceled) || out.Len() != 0 {
		t.Fatalf("cancellation failed: %v, %q", err, out.Bytes())
	}
}

func TestReadMemRejectsUnusableRanges(t *testing.T) {
	if err := readMemTo(holeReader{make([]byte, os.Getpagesize()), 0, os.Getpagesize()}, io.Discard, 0, uint64(os.Getpagesize())); err == nil {
		t.Fatal("accepted an entirely unreadable mapping")
	}
	if err := readMemTo(bytes.NewReader(nil), io.Discard, ^uint64(0)-1, 4); err == nil {
		t.Fatal("accepted an overflowing address range")
	}
}

func TestMapsSnapshotPreservesSourceWhenAlreadyInOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "maps.txt")
	data := []byte("1000-2000 r-xp 0 00:00 0 /data/local/tmp/lib.so\n")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(path, path); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("maps snapshot destroyed source: %q, %v", got, err)
	}
}
