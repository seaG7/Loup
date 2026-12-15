package astcore

import "math"

// FileHealth is a deterministic 1.0–10.0 single-file structural health score (CodeScene-inspired).
// Lives in Layer 2 (astcore) so verify, review, analytics, and mapgen all consume it with 0 DAG violations.
type FileHealth struct {
	Score           float64  `json:"score"` // 1.0 (critical) .. 10.0 (healthy)
	Tier            string   `json:"tier"`  // green (>=8.0) | yellow (5.0..7.9) | red (<5.0)
	BrainFunctions  int      `json:"brain_functions,omitzero"`
	DeepNestFuncs   int      `json:"deep_nest_funcs,omitzero"`
	ExcessArgFuncs  int      `json:"excess_arg_funcs,omitzero"`
	MaxComplexity   int      `json:"max_complexity,omitzero"`
	MaxNesting      int      `json:"max_nesting,omitzero"`
	Findings        []string `json:"findings,omitzero"`
}

// ComputeFileHealth evaluates structural biomarkers from a single parsed FileFacts (0 disk I/O, <0.05ms).
func ComputeFileHealth(f *FileFacts) FileHealth {
	if f == nil {
		return FileHealth{Score: 10.0, Tier: "green"}
	}
	score := 10.0
	fh := FileHealth{}

	// 1. Oversized file penalty (context-toxic > 500 / > 800 LOC; clean <=400 LOC gets 0 penalty)
	if f.LineCount > 800 {
		pen := min(2.4, 1.5+float64(f.LineCount-800)/500.0)
		score -= pen
		fh.Findings = append(fh.Findings, "oversized_file(>800 LOC)")
	} else if f.LineCount > 500 {
		score -= 0.25 + float64(f.LineCount-500)/1200.0
	}

	// 2. Per-function structural biomarkers
	bumpyCount := 0
	for _, s := range f.Symbols {
		if !IsFuncOrMethodKind(s.Kind) {
			continue
		}
		if s.CognitiveComplexity > fh.MaxComplexity {
			fh.MaxComplexity = s.CognitiveComplexity
		}
		if s.MaxNesting > fh.MaxNesting {
			fh.MaxNesting = s.MaxNesting
		}
		// Brain Method: long (>100 LOC) AND genuinely complex (CC >= 22 or branches >= 15)
		if s.LineCount > 100 && (s.CognitiveComplexity >= 22 || s.BranchCount >= 15) {
			fh.BrainFunctions++
		}
		// Deep Nesting (>= 5 levels, or >= 4 with high CC >= 20)
		if s.MaxNesting >= 5 || (s.MaxNesting >= 4 && s.CognitiveComplexity >= 20) {
			fh.DeepNestFuncs++
		}
		// Excess Parameters (>= 7 params)
		if s.ParamCount >= 7 {
			fh.ExcessArgFuncs++
		}
		// Bumpy Road: high complexity concentrated in multiple functions
		if s.CognitiveComplexity >= 20 {
			bumpyCount++
		}
	}

	if fh.BrainFunctions > 0 {
		score -= min(2.4, float64(fh.BrainFunctions)*0.75)
		fh.Findings = append(fh.Findings, "brain_method")
	}
	if fh.DeepNestFuncs > 0 {
		score -= min(1.5, float64(fh.DeepNestFuncs)*0.45)
		fh.Findings = append(fh.Findings, "deep_nesting")
	}
	if fh.ExcessArgFuncs > 0 {
		score -= min(0.7, float64(fh.ExcessArgFuncs)*0.20)
		fh.Findings = append(fh.Findings, "excess_arguments")
	}
	if bumpyCount >= 3 {
		score -= min(1.2, float64(bumpyCount-2)*0.25)
		fh.Findings = append(fh.Findings, "bumpy_road")
	}
	if fh.MaxComplexity >= 40 {
		score -= min(1.2, float64(fh.MaxComplexity-35)/30.0)
	}

	// Clamp to [1.0, 10.0] rounded to 1 decimal place
	score = math.Round(max(1.0, min(10.0, score))*10) / 10
	fh.Score = score
	switch {
	case score >= 8.0:
		fh.Tier = "green"
	case score >= 5.0:
		fh.Tier = "yellow"
	default:
		fh.Tier = "red"
	}
	return fh
}
