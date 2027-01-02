package openhack

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// LoadPaths loads one or more OpenHack engagement directories, run directories
// or report files. Missing optional files are ignored; corrupt files produce
// warnings instead of aborting the whole load.
func LoadPaths(paths ...string) (*Dataset, error) {
	ds := &Dataset{Engagements: []*EngagementData{}}
	if len(paths) == 0 {
		return nil, fmt.Errorf("openhack: at least one dir or report path is required")
	}
	byKey := map[string]*EngagementData{}
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		infos, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("openhack: stat %s: %w", p, err)
		}
		var engs []*EngagementData
		var warnings []string
		if infos.IsDir() {
			engs, warnings, err = loadDir(p)
		} else {
			engs, warnings, err = loadFile(p)
		}
		if err != nil {
			return nil, err
		}
		ds.Warnings = append(ds.Warnings, warnings...)
		for _, eng := range engs {
			if eng.Key == "" {
				eng.Key = engagementKey(eng.Info, eng.Dir)
			}
			if existing, ok := byKey[eng.Key]; ok {
				existing.Runs = append(existing.Runs, eng.Runs...)
				existing.Warnings = append(existing.Warnings, eng.Warnings...)
				// Fill missing metadata.
				if existing.Info.TargetURL == "" {
					existing.Info.TargetURL = eng.Info.TargetURL
				}
				if existing.Info.Name == "" {
					existing.Info.Name = eng.Info.Name
				}
				if len(existing.Info.Scope) == 0 {
					existing.Info.Scope = eng.Info.Scope
				}
			} else {
				byKey[eng.Key] = eng
				ds.Engagements = append(ds.Engagements, eng)
			}
		}
	}
	for _, eng := range ds.Engagements {
		sort.SliceStable(eng.Runs, func(i, j int) bool {
			if eng.Runs[i].Name != eng.Runs[j].Name {
				return eng.Runs[i].Name < eng.Runs[j].Name
			}
			return eng.Runs[i].ReportPath < eng.Runs[j].ReportPath
		})
	}
	sort.SliceStable(ds.Engagements, func(i, j int) bool {
		return ds.Engagements[i].Key < ds.Engagements[j].Key
	})
	return ds, nil
}

// LoadDir is a convenience wrapper for a single directory.
func LoadDir(dir string) (*Dataset, error) { return LoadPaths(dir) }

func loadDir(dir string) ([]*EngagementData, []string, error) {
	dir = filepath.Clean(dir)
	var warnings []string

	// 1) Engagement directory: engagement.json (+ runs/*/report.json).
	engPath := filepath.Join(dir, "engagement.json")
	runReport := filepath.Join(dir, "report.json")
	_, engErr := os.Stat(engPath)
	_, runErr := os.Stat(runReport)
	if engErr == nil {
		info, w := loadEngagementJSON(engPath)
		warnings = append(warnings, w...)
		eng := &EngagementData{Key: engagementKey(info, dir), Info: info, Dir: dir}
		runsDir := filepath.Join(dir, "runs")
		if st, err := os.Stat(runsDir); err == nil && st.IsDir() {
			entries, err := os.ReadDir(runsDir)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("read %s: %v", runsDir, err))
			}
			for _, ent := range entries {
				if !ent.IsDir() {
					// A flat runs/*.json report is also accepted.
					if strings.HasSuffix(ent.Name(), ".json") {
						p := filepath.Join(runsDir, ent.Name())
						if run, w := loadReportFile(p, strings.TrimSuffix(ent.Name(), ".json"), "", info); run != nil {
							eng.Runs = append(eng.Runs, run)
							eng.Warnings = append(eng.Warnings, w...)
						} else {
							warnings = append(warnings, w...)
						}
					}
					continue
				}
				runDir := filepath.Join(runsDir, ent.Name())
				rp := filepath.Join(runDir, "report.json")
				if _, err := os.Stat(rp); err != nil {
					// A run directory without report.json is tolerated (corrupt/partial).
					eng.Warnings = append(eng.Warnings, fmt.Sprintf("run %s: report.json missing", ent.Name()))
					continue
				}
				if run, w := loadReportFile(rp, ent.Name(), runDir, info); run != nil {
					if run.Report != nil && run.Report.Engagement.ID == "" {
						run.Report.Engagement = info
					}
					eng.Runs = append(eng.Runs, run)
					eng.Warnings = append(eng.Warnings, w...)
				} else {
					warnings = append(warnings, w...)
				}
			}
		} else if runErr == nil {
			// Report directly at engagement root.
			if run, w := loadReportFile(runReport, "report", dir, info); run != nil {
				eng.Runs = append(eng.Runs, run)
				eng.Warnings = append(eng.Warnings, w...)
			}
		}
		// Also allow flat report*.json files in the engagement root (samples/tests).
		if len(eng.Runs) == 0 {
			entries, _ := os.ReadDir(dir)
			for _, ent := range entries {
				if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") || ent.Name() == "engagement.json" {
					continue
				}
				p := filepath.Join(dir, ent.Name())
				// Only treat files that look like a report.
				if !looksLikeReport(p) {
					continue
				}
				if run, w := loadReportFile(p, strings.TrimSuffix(ent.Name(), ".json"), "", info); run != nil {
					eng.Runs = append(eng.Runs, run)
					eng.Warnings = append(eng.Warnings, w...)
				}
			}
		}
		return []*EngagementData{eng}, warnings, nil
	}

	// 2) A single run directory containing report.json.
	if runErr == nil {
		if run, w := loadReportFile(runReport, filepath.Base(dir), dir, EngagementInfo{}); run != nil {
			eng := engagementFromRun(run, dir)
			return []*EngagementData{eng}, warnings, nil
		} else {
			return nil, append(warnings, w...), nil
		}
	}

	// 3) Directory containing one or more engagement subdirectories.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, warnings, fmt.Errorf("openhack: read dir %s: %w", dir, err)
	}
	var engs []*EngagementData
	// A root directory might itself hold engagement JSON files + report files.
	var flatEngagement *EngagementInfo
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() {
			sub := filepath.Join(dir, name)
			if _, err := os.Stat(filepath.Join(sub, "engagement.json")); err == nil {
				subEngs, w, err := loadDir(sub)
				warnings = append(warnings, w...)
				if err != nil {
					warnings = append(warnings, err.Error())
					continue
				}
				engs = append(engs, subEngs...)
			} else if _, err := os.Stat(filepath.Join(sub, "report.json")); err == nil {
				subEngs, w, err := loadDir(sub)
				warnings = append(warnings, w...)
				if err == nil {
					engs = append(engs, subEngs...)
				}
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		p := filepath.Join(dir, name)
		if strings.HasSuffix(name, "-engagement.json") || name == "engagement.json" {
			info, w := loadEngagementJSON(p)
			warnings = append(warnings, w...)
			if flatEngagement == nil {
				flatEngagement = &info
			}
			continue
		}
		if looksLikeReport(p) {
			if run, w := loadReportFile(p, strings.TrimSuffix(name, ".json"), "", EngagementInfo{}); run != nil {
				eng := engagementFromRun(run, dir)
				eng.Runs = append(eng.Runs, run)
				engs = append(engs, eng)
			} else {
				warnings = append(warnings, w...)
			}
		}
	}
	if len(engs) == 0 && flatEngagement != nil {
		engs = append(engs, &EngagementData{Key: engagementKey(*flatEngagement, dir), Info: *flatEngagement, Dir: dir})
	}
	if len(engs) == 0 {
		warnings = append(warnings, fmt.Sprintf("no OpenHack engagement or report found in %s", dir))
	}
	return mergeByKey(engs), warnings, nil
}

func loadFile(path string) ([]*EngagementData, []string, error) {
	base := filepath.Base(path)
	if strings.HasSuffix(base, "-engagement.json") || base == "engagement.json" {
		info, w := loadEngagementJSON(path)
		eng := &EngagementData{Key: engagementKey(info, filepath.Dir(path)), Info: info, Dir: filepath.Dir(path)}
		return []*EngagementData{eng}, w, nil
	}
	run, w := loadReportFile(path, strings.TrimSuffix(base, filepath.Ext(base)), filepath.Dir(path), EngagementInfo{})
	if run == nil {
		return nil, w, nil
	}
	eng := engagementFromRun(run, filepath.Dir(path))
	eng.Runs = append(eng.Runs, run)
	return []*EngagementData{eng}, w, nil
}

func loadEngagementJSON(path string) (EngagementInfo, []string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return EngagementInfo{}, []string{fmt.Sprintf("read %s: %v", path, err)}
	}
	info, err := parseEngagementBytes(data)
	if err != nil {
		return EngagementInfo{}, []string{fmt.Sprintf("parse %s: %v", path, err)}
	}
	if info.Name == "" {
		info.Name = strings.TrimSuffix(filepath.Base(filepath.Dir(path)), ".json")
	}
	return info, nil
}

func looksLikeReport(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var probe map[string]json.RawMessage
	if json.Unmarshal(data, &probe) != nil {
		return false
	}
	for _, k := range []string{"schema", "findings", "unproven", "rejected", "target_url", "engagement"} {
		if _, ok := probe[k]; ok {
			return true
		}
	}
	return false
}

func loadReportFile(path, runName, runDir string, fallback EngagementInfo) (*Run, []string) {
	var warnings []string
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, []string{fmt.Sprintf("run %s: read %s: %v", runName, path, err)}
	}
	var report RunReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, []string{fmt.Sprintf("run %s: parse %s: %v", runName, path, err)}
	}
	// Normalize engagement fallback.
	info := report.Engagement
	if info.ID == "" && fallback.ID != "" {
		info.ID = fallback.ID
	}
	if info.Name == "" {
		info.Name = firstStr(fallback.Name, report.Engagement.Name)
	}
	if info.TargetURL == "" {
		info.TargetURL = firstStr(report.Engagement.TargetURL, report.TargetURL, fallback.TargetURL)
	}
	if len(info.Scope) == 0 {
		info.Scope = fallback.Scope
	}
	report.Engagement = info
	if report.TargetURL == "" {
		report.TargetURL = info.TargetURL
	}
	run := &Run{Name: runName, Dir: runDir, ReportPath: path, Report: &report}
	artifacts, w := loadOptionalArtifacts(runDir)
	run.Artifacts = artifacts
	warnings = append(warnings, w...)
	if len(report.Findings) == 0 && len(report.Rejected) == 0 && len(report.Unproven) == 0 &&
		report.Schema == "" && report.TargetURL == "" {
		warnings = append(warnings, fmt.Sprintf("run %s: report has no recognizable OpenHack fields", runName))
	}
	return run, warnings
}

func loadOptionalArtifacts(dir string) (OptionalArtifacts, []string) {
	var out OptionalArtifacts
	var warnings []string
	if dir == "" {
		return out, nil
	}
	if p := filepath.Join(dir, "graph.jsonl"); fileExists(p) {
		out.GraphPath = p
		nodes, edges, assets, err := scanGraphJSONL(p)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("graph.jsonl: %v", err))
		}
		out.GraphNodes, out.GraphEdges, out.GraphAssets = nodes, edges, assets
	}
	if p := filepath.Join(dir, "events.jsonl"); fileExists(p) {
		out.EventsPath = p
		n, err := countJSONLLines(p)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("events.jsonl: %v", err))
		}
		out.EventsCount = n
	}
	if p := filepath.Join(dir, "report.md"); fileExists(p) {
		out.ReportMDPath = p
		if b, err := os.ReadFile(p); err == nil {
			out.ReportMD = string(b)
		} else {
			warnings = append(warnings, fmt.Sprintf("report.md: %v", err))
		}
	}
	if p := filepath.Join(dir, "routes.md"); fileExists(p) {
		out.RoutesMDPath = p
		if b, err := os.ReadFile(p); err == nil {
			out.RoutesMD = string(b)
		} else {
			warnings = append(warnings, fmt.Sprintf("routes.md: %v", err))
		}
	}
	return out, warnings
}

func scanGraphJSONL(path string) (nodes, edges, assets int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var obj map[string]any
		if json.Unmarshal([]byte(line), &obj) != nil {
			continue
		}
		switch obj["op"] {
		case "node":
			nodes++
			if k, _ := obj["kind"].(string); k == "asset" {
				assets++
			}
		case "edge":
			edges++
		}
	}
	return nodes, edges, assets, sc.Err()
}

func countJSONLLines(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			n++
		}
	}
	return n, sc.Err()
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func engagementKey(info EngagementInfo, dir string) string {
	if id := strings.TrimSpace(info.ID); id != "" {
		return id
	}
	if name := strings.TrimSpace(info.Name); name != "" {
		return Slug(name)
	}
	if dir != "" {
		base := filepath.Base(filepath.Clean(dir))
		if base != "." && base != string(filepath.Separator) {
			return Slug(base)
		}
	}
	if target := strings.TrimSpace(info.TargetURL); target != "" {
		return Slug(target)
	}
	return "unknown-engagement"
}

func engagementFromRun(run *Run, dir string) *EngagementData {
	info := EngagementInfo{}
	if run != nil && run.Report != nil {
		info = run.Report.Engagement
		if info.TargetURL == "" {
			info.TargetURL = run.Report.TargetURL
		}
		if info.Name == "" {
			info.Name = firstStr(info.ID, run.Name)
		}
	}
	key := engagementKey(info, dir)
	if info.ID == "" {
		info.ID = key
	}
	if info.Name == "" {
		info.Name = key
	}
	return &EngagementData{Key: key, Info: info, Dir: dir}
}

func mergeByKey(engs []*EngagementData) []*EngagementData {
	byKey := map[string]*EngagementData{}
	var out []*EngagementData
	for _, e := range engs {
		if e == nil {
			continue
		}
		if e.Key == "" {
			e.Key = engagementKey(e.Info, e.Dir)
		}
		if ex, ok := byKey[e.Key]; ok {
			ex.Runs = append(ex.Runs, e.Runs...)
			ex.Warnings = append(ex.Warnings, e.Warnings...)
			continue
		}
		byKey[e.Key] = e
		out = append(out, e)
	}
	return out
}
