package gomemdump

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	MEM_MIN = 0x6000000000
	MEM_MAX = 0x7fffffffff
)

const (
	DumpWorkers  = 8
	ReadBufSize  = 128 * 1024
	MaxDumpSize  = 512 * 1024 * 1024
)

type MapEntry struct {
	StartAddr uint64
	EndAddr   uint64
	Offset    uint64
	Perms     string
	Path      string
}

func (e MapEntry) size() uint64    { return e.EndAddr - e.StartAddr }
func (e MapEntry) isExec() bool    { return strings.Contains(e.Perms, "x") }
func (e MapEntry) isAnon() bool    { return strings.HasPrefix(e.Path, "[") || strings.HasPrefix(e.Path, "/memfd:") }
func (e MapEntry) isInMemRange() bool    { return IsInMemRange(e.StartAddr, e.EndAddr) }


func IsInMemRange(start uint64, end uint64) bool {
	return start > MEM_MIN && end < MEM_MAX
}

func ToByteSize(size uint64) string {
	if size <= 0 {
		return "0 B"
	}

	units := []string{"B", "kB", "MB", "GB", "TB"}

	i := math.Floor(math.Log(float64(size)) / math.Log(1024))
	if int(i) >= len(units) {
		i = float64(len(units) - 1)
	}
	value := float64(size) / math.Pow(1024, i)
	formattedValue := strconv.FormatFloat(value, 'f', 2, 64)
	val, _ := strconv.ParseFloat(formattedValue, 64)

	return fmt.Sprintf("%g %s", val, units[int(i)])
}
