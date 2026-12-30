package graph

import (
	"encoding/binary"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	maxSCIPFileBytes   int64 = 64 * 1024 * 1024
	maxSCIPDocuments         = 200_000
	maxSCIPOccurrences       = 2_000_000
	maxSCIPMultiFiles        = 16
	scipRoleDefinition       = 0x1
	scipRoleImport           = 0x2
	scipRoleForwardDef       = 0x40
)

// SCIPStats records how many SCIP index units/documents were loaded and how many were stale.
type SCIPStats struct {
	LoadedUnits int `cbor:"1,keyasint" json:"loaded_units"`
	TotalDocs   int `cbor:"2,keyasint" json:"total_docs"`
	StaleDocs   int `cbor:"3,keyasint" json:"stale_docs"`
}

type scipDoc struct {
	relPath     string
	occurrences []scipOccurrence
	implRels    []scipImplRel
	symNames    map[string]string // scip symbol -> display_name from Document.symbols
}

type scipImplRel struct {
	implSymbol  string
	ifaceSymbol string
}

type scipOccurrence struct {
	symbol      string
	symbolRoles int32
	startLine   int32
	endLine     int32 // populated from SCIP Occurrence.enclosing_range (field 7) when present
}


// readGitHeadSHAFast resolves HEAD commit SHA in pure Go without spawning git.exe (Layer 3 isolation),
// supporting linked worktrees (`commondir`), `packed-refs`, and strict ref-path validation!
func readGitHeadSHAFast(repoRoot string) string {
	gitDir := filepath.Join(repoRoot, ".git")
	if info, err := os.Stat(gitDir); err == nil && !info.IsDir() {
		if b, err := os.ReadFile(gitDir); err == nil {
			line := strings.TrimSpace(string(b))
			if strings.HasPrefix(line, "gitdir:") {
				rel := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
				if filepath.IsAbs(rel) {
					gitDir = filepath.Clean(rel)
				} else {
					gitDir = filepath.Clean(filepath.Join(repoRoot, rel))
				}
			}
		}
	}
	commonDir := gitDir
	if rawCommon, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		if rel := strings.TrimSpace(string(rawCommon)); rel != "" {
			if filepath.IsAbs(rel) {
				commonDir = filepath.Clean(rel)
			} else {
				commonDir = filepath.Clean(filepath.Join(gitDir, rel))
			}
		}
	}
	headRaw, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return ""
	}
	head := strings.TrimSpace(string(headRaw))
	if !strings.HasPrefix(head, "ref:") {
		return head
	}
	refName := strings.TrimSpace(strings.TrimPrefix(head, "ref:"))
	if refName == "" || strings.HasPrefix(refName, "/") || strings.Contains(refName, "..") || strings.Contains(refName, `\`) {
		return ""
	}
	for _, baseDir := range []string{gitDir, commonDir} {
		if refRaw, err := os.ReadFile(filepath.Join(baseDir, filepath.FromSlash(refName))); err == nil {
			if sha := strings.TrimSpace(string(refRaw)); sha != "" {
				return sha
			}
		}
	}
	// Fallback to packed-refs in commonDir (standard after `git gc` or CI clones!)
	if packedRaw, err := os.ReadFile(filepath.Join(commonDir, "packed-refs")); err == nil {
		for line := range strings.SplitSeq(strings.ReplaceAll(string(packedRaw), "\r\n", "\n"), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "^") {
				continue
			}
			sha, name, ok := strings.Cut(t, " ")
			if ok && strings.TrimSpace(name) == refName {
				return strings.TrimSpace(sha)
			}
		}
	}
	return ""
}


// scipShortSymbolName extracts a human-readable identifier from a SCIP symbol string
// per the SCIP spec (`<scheme> <manager> <pkg> <ver> <descriptors>`), parsing the 5 header fields
// left-to-right so C++ signatures containing spaces (`foo(int, const char *)`) aren't truncated,
// stripping backticks and `(+N)` overload suffixes while preserving `Type.Method`.
func scipShortSymbolName(sym string) string {
	s := strings.TrimSpace(sym)
	if s == "" {
		return ""
	}
	// Advance past the 4 header spaces (`scheme manager pkg ver `) to isolate `<descriptors>`.
	// Some package names/versions contain escaped spaces (`  `); skip 4 single-space delimiters left-to-right.
	spaces := 0
	descStart := -1
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			if i+1 < len(s) && s[i+1] == ' ' {
				i++ // SCIP escaped literal space inside package name
				continue
			}
			spaces++
			if spaces == 4 {
				descStart = i + 1
				break
			}
		}
	}
	if descStart >= 0 && descStart < len(s) {
		s = s[descStart:]
	} else if idx := strings.LastIndexByte(s, ' '); idx >= 0 && idx+1 < len(s) {
		s = s[idx+1:]
	}
	// Strip SCIP backticks (`\`foo\``)
	s = strings.ReplaceAll(s, "`", "")
	// Strip EVERY balanced `(...)` group iteratively (overload disambiguators `(+N)`, parameter lists
	// `(int)`, `(java/lang/String)`, `(int, const char *)`, empty `()`) BEFORE splitting on `/`!
	s = stripBalancedParens(s)
	if slash := strings.LastIndexByte(s, '/'); slash >= 0 && slash+1 < len(s) {
		s = s[slash+1:]
	}
	// Strip SCIP descriptor punctuation (`.`, `#`, `:`, `!`, `[T]`) while keeping `Type.Method`.
	s = strings.TrimRight(s, ".#:!()")
	s = strings.ReplaceAll(s, "#", ".")
	s = strings.Trim(s, ". ")
	if s == "" || len(s) > 96 {
		return ""
	}
	return s
}

func stripBalancedParens(s string) string {
	if !strings.ContainsRune(s, '(') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 {
				b.WriteByte(s[i])
			}
		}
	}
	return b.String()
}

// decodeSCIPIndex implements a strict, bounded pure-Go proto3 wire decoder for `scip.Index`.
func decodeSCIPIndex(buf []byte) ([]scipDoc, bool) {
	docs, _, ok := decodeSCIPIndexWithMeta(buf)
	return docs, ok
}

func decodeSCIPIndexWithMeta(buf []byte) ([]scipDoc, string, bool) {
	var docs []scipDoc
	var projectRoot string
	totalOcc := 0
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return nil, "", false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 1 && wireType == 2 {
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return nil, "", false
			}
			pos = nextPos
			if pr, ok := decodeSCIPMetadataProjectRoot(sub); ok && pr != "" {
				projectRoot = pr
			}
			continue
		}
		if fieldNum == 2 && wireType == 2 {
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return nil, "", false
			}
			pos = nextPos
			if len(docs) >= maxSCIPDocuments {
				break
			}
			d, occCount, ok := decodeSCIPDocument(sub, maxSCIPOccurrences-totalOcc)
			if !ok {
				return nil, "", false
			}
			totalOcc += occCount
			if d.relPath != "" {
				docs = append(docs, d)
			}
			continue
		}
		nextPos, ok := skipProtoField(buf, pos, wireType)
		if !ok {
			return nil, "", false
		}
		pos = nextPos
	}
	return docs, projectRoot, true
}

func decodeSCIPMetadataProjectRoot(buf []byte) (string, bool) {
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return "", false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 3 && wireType == 2 {
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return "", false
			}
			pos = nextPos
			return strings.TrimSpace(string(sub)), true
		}
		nextPos, ok := skipProtoField(buf, pos, wireType)
		if !ok {
			return "", false
		}
		pos = nextPos
	}
	return "", true
}

func scipProjectRootPrefix(projectRootURI, repoRoot string) string {
	if projectRootURI == "" || repoRoot == "" {
		return ""
	}
	raw := strings.TrimSpace(projectRootURI)
	if u, err := url.Parse(raw); err == nil && u.Scheme == "file" {
		p := u.Path
		// Handle Windows `file://C:/repo/sub` (Host == "C:") without turning it into UNC `//C:/...`!
		if len(u.Host) == 2 && u.Host[1] == ':' {
			p = u.Host + p
		} else if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
			p = "//" + u.Host + p
		}
		if len(p) >= 3 && p[0] == '/' && p[2] == ':' {
			p = p[1:]
		}
		raw = filepath.FromSlash(p)
	}
	cleanRepo := filepath.Clean(repoRoot)
	cleanRaw := filepath.Clean(raw)
	if rel, err := filepath.Rel(cleanRepo, cleanRaw); err == nil {
		rel = filepath.ToSlash(rel)
		if rel != "." && rel != "" && !strings.HasPrefix(rel, "..") && !strings.HasPrefix(rel, "/") {
			return strings.TrimSuffix(rel, "/")
		}
	}
	// Windows case-insensitive drive/folder mismatch fallback (`file:///d%3A/reps/loup/apps/web` vs `D:\Reps\Loup`)!
	if runtime.GOOS == "windows" {
		repoSlash := strings.TrimSuffix(filepath.ToSlash(cleanRepo), "/")
		rawSlash := strings.TrimSuffix(filepath.ToSlash(cleanRaw), "/")
		if len(rawSlash) > len(repoSlash)+1 && strings.EqualFold(rawSlash[:len(repoSlash)], repoSlash) && rawSlash[len(repoSlash)] == '/' {
			rel := strings.TrimPrefix(rawSlash[len(repoSlash)+1:], "/")
			if rel != "" && !strings.HasPrefix(rel, "..") {
				return rel
			}
		}
	}
	return ""
}

func decodeSCIPDocument(buf []byte, occBudget int) (scipDoc, int, bool) {
	var doc scipDoc
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return scipDoc{}, 0, false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		switch {
		case fieldNum == 1 && wireType == 2:
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return scipDoc{}, 0, false
			}
			pos = nextPos
			rel := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(string(sub))), "./")
			if !strings.Contains(rel, "..") && !strings.HasPrefix(rel, "/") {
				doc.relPath = rel
			}
		case fieldNum == 2 && wireType == 2:
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return scipDoc{}, 0, false
			}
			pos = nextPos
			if len(doc.occurrences) >= occBudget {
				continue
			}
			occ, ok := decodeSCIPOccurrence(sub)
			if !ok {
				return scipDoc{}, 0, false
			}
			if occ.symbol != "" {
				doc.occurrences = append(doc.occurrences, occ)
			}
		case fieldNum == 3 && wireType == 2:
			// SCIP Document.symbols (`repeated SymbolInformation`): decode `display_name` + `is_implementation` relationships!
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return scipDoc{}, 0, false
			}
			pos = nextPos
			if symID, dispName, rels, ok := decodeSCIPSymbolInfo(sub); ok {
				if symID != "" && dispName != "" {
					if doc.symNames == nil {
						doc.symNames = make(map[string]string)
					}
					doc.symNames[symID] = dispName
				}
				if len(rels) > 0 {
					doc.implRels = append(doc.implRels, rels...)
				}
			}
		default:
			nextPos, ok := skipProtoField(buf, pos, wireType)
			if !ok {
				return scipDoc{}, 0, false
			}
			pos = nextPos
		}
	}
	return doc, len(doc.occurrences), true
}

func decodeSCIPOccurrence(buf []byte) (scipOccurrence, bool) {
	var occ scipOccurrence
	var enclosingVals []int32
	hasLine := false
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return scipOccurrence{}, false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		switch {
		case fieldNum == 1 && wireType == 2:
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return scipOccurrence{}, false
			}
			pos = nextPos
			rPos := 0
			for rPos < len(sub) {
				v, rn := binary.Uvarint(sub[rPos:])
				if rn <= 0 {
					return scipOccurrence{}, false
				}
				rPos += rn
				if !hasLine {
					occ.startLine = int32(v) + 1
					hasLine = true
				}
			}
		case fieldNum == 1 && wireType == 0:
			v, vn := binary.Uvarint(buf[pos:])
			if vn <= 0 {
				return scipOccurrence{}, false
			}
			pos += vn
			if !hasLine {
				occ.startLine = int32(v) + 1
				hasLine = true
			}
		case fieldNum == 2 && wireType == 2:
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return scipOccurrence{}, false
			}
			pos = nextPos
			occ.symbol = string(sub)
		case fieldNum == 3 && wireType == 0:
			v, vn := binary.Uvarint(buf[pos:])
			if vn <= 0 {
				return scipOccurrence{}, false
			}
			pos += vn
			occ.symbolRoles = int32(v)
		case fieldNum == 7 && wireType == 2:
			// SCIP Occurrence.enclosing_range (packed repeated int32): 3-elem [sLine, sChar, eChar] or 4-elem [sLine, sChar, eLine, eChar].
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return scipOccurrence{}, false
			}
			pos = nextPos
			for rPos := 0; rPos < len(sub); {
				v, rn := binary.Uvarint(sub[rPos:])
				if rn <= 0 {
					return scipOccurrence{}, false
				}
				rPos += rn
				enclosingVals = append(enclosingVals, int32(v))
			}
		case fieldNum == 7 && wireType == 0:
			// Unpacked repeated int32 wireType 0 for Occurrence.enclosing_range
			v, vn := binary.Uvarint(buf[pos:])
			if vn <= 0 {
				return scipOccurrence{}, false
			}
			pos += vn
			enclosingVals = append(enclosingVals, int32(v))
		default:
			nextPos, ok := skipProtoField(buf, pos, wireType)
			if !ok {
				return scipOccurrence{}, false
			}
			pos = nextPos
		}
	}
	if len(enclosingVals) >= 4 {
		occ.endLine = enclosingVals[2] + 1
	} else if len(enclosingVals) == 3 {
		occ.endLine = enclosingVals[0] + 1
	}
	return occ, true
}

// decodeSCIPSymbolInfo extracts symbol ID, optional `display_name` (field 6), and `is_implementation`
// relationships (field 4 = repeated Relationship{field 1 = symbol, field 3 = is_implementation}).
func decodeSCIPSymbolInfo(buf []byte) (sym string, displayName string, impls []scipImplRel, ok bool) {
	var targets []string
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return "", "", nil, false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		switch {
		case fieldNum == 1 && wireType == 2:
			sub, nextPos, rOK := readProtoBytes(buf, pos)
			if !rOK {
				return "", "", nil, false
			}
			pos = nextPos
			sym = string(sub)
		case fieldNum == 4 && wireType == 2:
			sub, nextPos, rOK := readProtoBytes(buf, pos)
			if !rOK {
				return "", "", nil, false
			}
			pos = nextPos
			if tgt, isImpl, rOK2 := decodeSCIPRelationship(sub); rOK2 && isImpl && tgt != "" {
				targets = append(targets, tgt)
			}
		case fieldNum == 6 && wireType == 2:
			sub, nextPos, rOK := readProtoBytes(buf, pos)
			if !rOK {
				return "", "", nil, false
			}
			pos = nextPos
			displayName = strings.TrimSpace(string(sub))
		default:
			nextPos, rOK := skipProtoField(buf, pos, wireType)
			if !rOK {
				return "", "", nil, false
			}
			pos = nextPos
		}
	}
	if sym == "" || len(targets) == 0 {
		return sym, displayName, nil, true
	}
	out := make([]scipImplRel, 0, len(targets))
	for _, t := range targets {
		out = append(out, scipImplRel{implSymbol: sym, ifaceSymbol: t})
	}
	return sym, displayName, out, true
}

func decodeSCIPRelationship(buf []byte) (targetSym string, isImpl bool, ok bool) {
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return "", false, false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		switch {
		case fieldNum == 1 && wireType == 2:
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return "", false, false
			}
			pos = nextPos
			targetSym = string(sub)
		case fieldNum == 3 && wireType == 0:
			v, vn := binary.Uvarint(buf[pos:])
			if vn <= 0 {
				return "", false, false
			}
			pos += vn
			isImpl = v != 0
		default:
			nextPos, ok := skipProtoField(buf, pos, wireType)
			if !ok {
				return "", false, false
			}
			pos = nextPos
		}
	}
	return targetSym, isImpl, true
}

func readProtoBytes(buf []byte, pos int) ([]byte, int, bool) {
	length, n := binary.Uvarint(buf[pos:])
	if n <= 0 {
		return nil, pos, false
	}
	pos += n
	if length > uint64(len(buf)-pos) {
		return nil, pos, false
	}
	end := pos + int(length)
	return buf[pos:end], end, true
}

func skipProtoField(buf []byte, pos int, wireType uint64) (int, bool) {
	switch wireType {
	case 0:
		_, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return pos, false
		}
		return pos + n, true
	case 1:
		if pos+8 > len(buf) {
			return pos, false
		}
		return pos + 8, true
	case 2:
		_, nextPos, ok := readProtoBytes(buf, pos)
		return nextPos, ok
	case 5:
		if pos+4 > len(buf) {
			return pos, false
		}
		return pos + 4, true
	default:
		return pos, false
	}
}
