package shm

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// SystemStats summarizes host CPU, memory, load, uptime, and OLS process state from /proc.
type SystemStats struct {
	CPUPercent     float64 `json:"cpu_percent"`
	MemTotalBytes  uint64  `json:"mem_total_bytes"`
	MemAvailBytes  uint64  `json:"mem_avail_bytes"`
	MemUsedBytes   uint64  `json:"mem_used_bytes"`
	MemUsedPercent float64 `json:"mem_used_percent"`
	Load1          float64 `json:"load_1"`
	Load5          float64 `json:"load_5"`
	Load15         float64 `json:"load_15"`
	UptimeSecs     float64 `json:"uptime_secs"`
	OLSMasterPID   int     `json:"ols_master_pid"`
	OLSWorkers     int     `json:"ols_workers"`
	OLSRunning     bool    `json:"ols_running"`
}

// ProcCollector tracks the previous /proc/stat sample to compute CPU utilization deltas.
type ProcCollector struct {
	mu        sync.Mutex
	prevTotal uint64
	prevIdle  uint64
}

// NewProcCollector returns a new /proc metrics collector.
func NewProcCollector() *ProcCollector {
	return &ProcCollector{}
}

// Collect reads /proc/stat, /proc/meminfo, /proc/loadavg, /proc/uptime, and OLS PIDs.
func (c *ProcCollector) Collect() SystemStats {
	var st SystemStats
	st.CPUPercent = c.readCPU()
	readMeminfo(&st)
	readLoadavg(&st)
	readUptime(&st)
	st.OLSMasterPID, st.OLSWorkers = inspectOLSProcesses()
	st.OLSRunning = st.OLSMasterPID > 0
	return st
}

func (c *ProcCollector) readCPU() float64 {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	firstLine, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(firstLine)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0
	}
	var total, idle uint64
	for i := 1; i < len(fields); i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			continue
		}
		total += v
		if i == 4 || i == 5 { // idle + iowait
			idle += v
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.prevTotal == 0 || total <= c.prevTotal {
		c.prevTotal = total
		c.prevIdle = idle
		return 0
	}
	dt := float64(total - c.prevTotal)
	di := float64(idle - c.prevIdle)
	c.prevTotal = total
	c.prevIdle = idle
	if dt <= 0 {
		return 0
	}
	pct := (dt - di) * 100.0 / dt
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

func readMeminfo(st *SystemStats) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			st.MemTotalBytes = kb * 1024
		case "MemAvailable:":
			st.MemAvailBytes = kb * 1024
		}
	}
	if st.MemTotalBytes >= st.MemAvailBytes {
		st.MemUsedBytes = st.MemTotalBytes - st.MemAvailBytes
	}
	if st.MemTotalBytes > 0 {
		st.MemUsedPercent = float64(st.MemUsedBytes) * 100.0 / float64(st.MemTotalBytes)
	}
}

func readLoadavg(st *SystemStats) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return
	}
	fields := strings.Fields(string(data))
	if len(fields) >= 3 {
		if v, perr := strconv.ParseFloat(fields[0], 64); perr == nil {
			st.Load1 = v
		}
		if v, perr := strconv.ParseFloat(fields[1], 64); perr == nil {
			st.Load5 = v
		}
		if v, perr := strconv.ParseFloat(fields[2], 64); perr == nil {
			st.Load15 = v
		}
	}
}

func readUptime(st *SystemStats) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return
	}
	fields := strings.Fields(string(data))
	if len(fields) >= 1 {
		if v, perr := strconv.ParseFloat(fields[0], 64); perr == nil {
			st.UptimeSecs = v
		}
	}
}

func inspectOLSProcesses() (masterPID, workers int) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, 0
	}
	var olsPIDs []int
	pidParent := make(map[int]int)
	for _, ent := range entries {
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 0 {
			continue
		}
		comm, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "comm")) //nolint:gocritic // filepathJoin: fixed Linux procfs root
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(comm))
		if name != "openlitespeed" && name != "litespeed" {
			continue
		}
		cmdline, cerr := os.ReadFile(filepath.Join("/proc", ent.Name(), "cmdline")) //nolint:gocritic // filepathJoin: fixed Linux procfs root
		if cerr != nil {
			continue
		}
		if !bytes.Contains(cmdline, []byte("litespeed")) && !bytes.Contains(cmdline, []byte("openlitespeed")) {
			continue
		}
		olsPIDs = append(olsPIDs, pid)
		status, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "status")) //nolint:gocritic // filepathJoin: fixed Linux procfs root
		if err == nil {
			for _, line := range strings.Split(string(status), "\n") {
				if strings.HasPrefix(line, "PPid:") {
					if pp, perr := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "PPid:"))); perr == nil {
						pidParent[pid] = pp
					}
					break
				}
			}
		}
	}
	if len(olsPIDs) == 0 {
		return 0, 0
	}
	pidSet := make(map[int]bool, len(olsPIDs))
	for _, p := range olsPIDs {
		pidSet[p] = true
	}
	for _, p := range olsPIDs {
		if !pidSet[pidParent[p]] {
			if masterPID == 0 || p < masterPID {
				masterPID = p
			}
		} else {
			workers++
		}
	}
	if masterPID == 0 {
		masterPID = olsPIDs[0]
	}
	return masterPID, workers
}
