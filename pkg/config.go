package gomemdump

// Address range considered "interesting" on 64-bit Android. Segments outside
// this window are almost always kernel/linker pages or guard regions.
const (
	MEM_MIN = 0x6000000000
	MEM_MAX = 0x7fffffffff
)

// Tuning knobs for the dumper pipeline.
const (
	DumpWorkers = 8
	ReadBufSize = 128 * 1024
	MaxDumpSize = 512 * 1024 * 1024
)

// Options controls dumper behavior. Zero value is valid and matches the
// default "native libs from the app" use case.
type Options struct {
	// LibFilter, when non-empty, keeps only segments whose path contains
	// this substring.
	LibFilter string

	// DumpDex enables DEX/OAT/ODEX/VDEX/ART artifacts and the
	// /data/dalvik-cache tree. Off by default because these files are
	// typically large and rarely what a caller wants from a native dump.
	DumpDex bool
}

// IsInMemRange reports whether [start,end) lies within the interesting
// 64-bit userspace window.
func IsInMemRange(start, end uint64) bool {
	return start > MEM_MIN && end < MEM_MAX
}
