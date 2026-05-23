package main

import (
	"bufio"
	"flag"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type LogEntry struct {
	IP          string
	RemoteUser  string
	Time        time.Time
	Method      string
	URL         string
	Protocol    string
	Status      int
	BytesSent   int
	Referer     string
	UserAgent   string
	RequestTime float64
}

type Stats struct {
	ipCount        map[string]int
	urlData        map[string]*URLStats
	statusCount    map[int]int
	hourCount      map[int]int
	slowRequests   []LogEntry
	totalRequests  int
	totalBytes     int64
}

type URLStats struct {
	count     int
	totalTime float64
}

var (
	logRegex = regexp.MustCompile(`^(\S+) - (\S+) \[([^\]]+)\] "(\S+) (\S+) (\S+)" (\d+) (\d+) "([^"]*)" "([^"]*)"(?:\s+([\d.]+))?`)
)

func parseTime(timeStr string) (time.Time, error) {
	return time.Parse("02/Jan/2006:15:04:05 -0700", timeStr)
}

func parseLine(line string) (*LogEntry, error) {
	matches := logRegex.FindStringSubmatch(line)
	if matches == nil {
		return nil, fmt.Errorf("invalid log format: %s", line)
	}

	t, err := parseTime(matches[3])
	if err != nil {
		return nil, fmt.Errorf("parse time error: %v", err)
	}

	status, _ := strconv.Atoi(matches[7])
	bytesSent, _ := strconv.Atoi(matches[8])

	var requestTime float64
	if len(matches) > 11 && matches[11] != "" {
		requestTime, _ = strconv.ParseFloat(matches[11], 64)
	}

	return &LogEntry{
		IP:          matches[1],
		RemoteUser:  matches[2],
		Time:        t,
		Method:      matches[4],
		URL:         matches[5],
		Protocol:    matches[6],
		Status:      status,
		BytesSent:   bytesSent,
		Referer:     matches[9],
		UserAgent:   matches[10],
		RequestTime: requestTime,
	}, nil
}

func newStats() *Stats {
	return &Stats{
		ipCount:     make(map[string]int),
		urlData:     make(map[string]*URLStats),
		statusCount: make(map[int]int),
		hourCount:   make(map[int]int),
	}
}

func (s *Stats) add(entry *LogEntry, stripQuery bool) {
	s.totalRequests++
	s.totalBytes += int64(entry.BytesSent)

	s.ipCount[entry.IP]++

	urlKey := entry.URL
	if stripQuery {
		if parsed, err := url.Parse(entry.URL); err == nil {
			urlKey = parsed.Path
		}
	}
	if _, ok := s.urlData[urlKey]; !ok {
		s.urlData[urlKey] = &URLStats{}
	}
	s.urlData[urlKey].count++
	s.urlData[urlKey].totalTime += entry.RequestTime

	s.statusCount[entry.Status]++
	s.hourCount[entry.Time.Hour()]++
}

type kv struct {
	Key   string
	Value int
}

type kvFloat struct {
	Key   string
	Count int
	Avg   float64
}

func sortMapByValue(m map[string]int, topN int) []kv {
	var kvs []kv
	for k, v := range m {
		kvs = append(kvs, kv{k, v})
	}
	sort.Slice(kvs, func(i, j int) bool {
		return kvs[i].Value > kvs[j].Value
	})
	if topN > 0 && topN < len(kvs) {
		return kvs[:topN]
	}
	return kvs
}

func sortURLs(m map[string]*URLStats, topN int) []kvFloat {
	var kvs []kvFloat
	for k, v := range m {
		avg := 0.0
		if v.count > 0 {
			avg = v.totalTime / float64(v.count)
		}
		kvs = append(kvs, kvFloat{k, v.count, avg})
	}
	sort.Slice(kvs, func(i, j int) bool {
		return kvs[i].Count > kvs[j].Count
	})
	if topN > 0 && topN < len(kvs) {
		return kvs[:topN]
	}
	return kvs
}

func printTopIPs(s *Stats, topN int) {
	fmt.Println("\n=== Top IP Addresses ===")
	fmt.Printf("%-20s %10s\n", "IP", "Count")
	fmt.Println(strings.Repeat("-", 32))
	for _, item := range sortMapByValue(s.ipCount, topN) {
		fmt.Printf("%-20s %10d\n", item.Key, item.Value)
	}
}

func printTopURLs(s *Stats, topN int) {
	fmt.Println("\n=== Top Request URLs ===")
	fmt.Printf("%-50s %8s %12s\n", "URL", "Count", "Avg Time(s)")
	fmt.Println(strings.Repeat("-", 72))
	for _, item := range sortURLs(s.urlData, topN) {
		fmt.Printf("%-50s %8d %12.4f\n", truncate(item.Key, 50), item.Count, item.Avg)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

func printStatusDistribution(s *Stats) {
	fmt.Println("\n=== Status Code Distribution ===")
	fmt.Printf("%-10s %10s %8s\n", "Status", "Count", "Percent")
	fmt.Println(strings.Repeat("-", 30))

	type statusKV struct {
		Key   int
		Value int
	}
	var kvs []statusKV
	for k, v := range s.statusCount {
		kvs = append(kvs, statusKV{k, v})
	}
	sort.Slice(kvs, func(i, j int) bool {
		return kvs[i].Value > kvs[j].Value
	})

	for _, item := range kvs {
		percent := 0.0
		if s.totalRequests > 0 {
			percent = float64(item.Value) / float64(s.totalRequests) * 100
		}
		fmt.Printf("%-10d %10d %7.2f%%\n", item.Key, item.Value, percent)
	}
}

func printHourlyDistribution(s *Stats) {
	fmt.Println("\n=== Hourly Request Distribution ===")
	maxCount := 0
	for i := 0; i < 24; i++ {
		if s.hourCount[i] > maxCount {
			maxCount = s.hourCount[i]
		}
	}

	maxBarWidth := 50
	for i := 0; i < 24; i++ {
		count := s.hourCount[i]
		barWidth := 0
		if maxCount > 0 {
			barWidth = count * maxBarWidth / maxCount
		}
		bar := strings.Repeat("#", barWidth)
		if count == 0 {
			bar = "0"
		}
		fmt.Printf("%02d: %-*s %d\n", i, maxBarWidth, bar, count)
	}
}

func printSlowRequests(s *Stats, slowThreshold float64) {
	fmt.Printf("\n=== Slow Requests (response time > %.2fs) ===", slowThreshold)
	if len(s.slowRequests) == 0 {
		fmt.Println("\nNo slow requests found.")
		return
	}
	fmt.Printf(" (Total: %d)\n", len(s.slowRequests))
	fmt.Printf("%-25s %-15s %-10s %-50s %10s\n", "Time", "IP", "Status", "URL", "Time(s)")
	fmt.Println(strings.Repeat("-", 115))

	sort.Slice(s.slowRequests, func(i, j int) bool {
		return s.slowRequests[i].RequestTime > s.slowRequests[j].RequestTime
	})

	for _, entry := range s.slowRequests {
		fmt.Printf("%-25s %-15s %-10d %-50s %10.4f\n",
			entry.Time.Format("2006-01-02 15:04:05"),
			entry.IP,
			entry.Status,
			truncate(entry.URL, 50),
			entry.RequestTime,
		)
	}
}

func printSummary(s *Stats) {
	fmt.Println("=== Summary ===")
	fmt.Printf("Total Requests: %d\n", s.totalRequests)
	fmt.Printf("Total Traffic: %s\n", formatBytes(s.totalBytes))
	fmt.Printf("Unique IPs: %d\n", len(s.ipCount))
	fmt.Printf("Unique URLs: %d\n", len(s.urlData))
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

func main() {
	filePath := flag.String("file", "", "Path to nginx access log file")
	topN := flag.Int("top", 10, "Number of top items to show")
	slowThreshold := flag.Float64("slow", 1.0, "Slow request threshold in seconds")
	stripQuery := flag.Bool("strip-query", false, "Strip query string from URL when counting")
	sinceStr := flag.String("since", "", "Start time (format: 02/Jan/2006:15:04:05 -0700)")
	untilStr := flag.String("until", "", "End time (format: 02/Jan/2006:15:04:05 -0700)")

	flag.Parse()

	if *filePath == "" {
		fmt.Println("Error: --file is required")
		flag.Usage()
		os.Exit(1)
	}

	var since, until time.Time
	var err error

	if *sinceStr != "" {
		since, err = time.Parse("02/Jan/2006:15:04:05 -0700", *sinceStr)
		if err != nil {
			fmt.Printf("Error parsing --since: %v\n", err)
			os.Exit(1)
		}
		since = since.UTC()
	}

	if *untilStr != "" {
		until, err = time.Parse("02/Jan/2006:15:04:05 -0700", *untilStr)
		if err != nil {
			fmt.Printf("Error parsing --until: %v\n", err)
			os.Exit(1)
		}
		until = until.UTC()
	}

	file, err := os.Open(*filePath)
	if err != nil {
		fmt.Printf("Error opening file: %v\n", err)
		os.Exit(1)
	}
	defer file.Close()

	stats := newStats()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		if line == "" {
			continue
		}

		entry, err := parseLine(line)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: line %d: %v\n", lineNum, err)
			continue
		}

		entryTimeUTC := entry.Time.UTC()
		if !since.IsZero() && entryTimeUTC.Before(since) {
			continue
		}
		if !until.IsZero() && entryTimeUTC.After(until) {
			continue
		}

		stats.add(entry, *stripQuery)

		if entry.RequestTime > *slowThreshold {
			stats.slowRequests = append(stats.slowRequests, *entry)
		}
	}

	if err := scanner.Err(); err != nil {
		fmt.Printf("Error reading file: %v\n", err)
		os.Exit(1)
	}

	if stats.totalRequests == 0 {
		fmt.Println("No log entries found.")
		return
	}

	printSummary(stats)
	printTopIPs(stats, *topN)
	printTopURLs(stats, *topN)
	printStatusDistribution(stats)
	printHourlyDistribution(stats)
	printSlowRequests(stats, *slowThreshold)

	fmt.Println()
}
