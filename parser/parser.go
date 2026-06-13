package parser

import (
	"bufio"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type LogEntry struct {
	ID      int    `json:"id"`
	Raw     string `json:"raw"`
	Body    string
	Tokens  []string `json:"tokens"`
	LineNum int      `json:"line_num"`
}

type Template struct {
	ID            int      `json:"id"`
	Pattern       []string `json:"pattern"`
	LogIDs        []int    `json:"log_ids"`
	Count         int      `json:"count"`
	SampleRawLogs []string `json:"sample_raw_logs"`
	LineNumbers   []int    `json:"line_numbers"`
}

type SessionMetadata struct {
	SessionID      string    `json:"session_id"`
	Timestamp      time.Time `json:"timestamp"`
	InputFile      string    `json:"input_file"`
	TotalLogs      int       `json:"total_logs"`
	TemplateCount  int       `json:"template_count"`
	MergedCount    int       `json:"merged_count"`
	ReductionRate  float64   `json:"reduction_rate_percent"`
	MergeThreshold float64   `json:"merge_threshold"`
	DurationMs     int64     `json:"duration_ms"`
}

type TreeNode struct {
	Token    string
	Children map[string]*TreeNode
	LogIDs   []int
	IsLeaf   bool
}

type ParallelTreeBuilder struct {
	numWorkers int
	trees      []*Parser
	mu         sync.Mutex
	parser     *Parser
}

type ParserConfig struct {
	UseAntonymGuard bool
}

func NewParallelTreeBuilder(parser *Parser) *ParallelTreeBuilder {
	numWorkers := runtime.NumCPU()
	if numWorkers > 4 {
		numWorkers = 4
	}

	return &ParallelTreeBuilder{
		numWorkers: numWorkers,
		trees:      make([]*Parser, numWorkers),
		parser:     parser,
	}
}

type Parser struct {
	filepath        string
	useAntonymGuard bool
	syslogLike      bool
	streamingMode   bool
	antonymPairs    map[string]string
	positiveWords   map[string]bool
	negativeWords   map[string]bool
	forest          map[string]*TreeNode
	templates       []Template
	numberPattern   *regexp.Regexp
	ipPattern       *regexp.Regexp
	pathPattern     *regexp.Regexp
	hexPattern      *regexp.Regexp
	hasDigit        *regexp.Regexp
	hasLetter       *regexp.Regexp
	anchorPattern   *regexp.Regexp
	tsPattern       *regexp.Regexp
	syslogPattern   *regexp.Regexp
	sessionID       string
	startTime       time.Time
	totalLogs       int
	preMergeCount   int
	logIDToRaw      map[int]string
	maxRawRetention int
}

// func NewParser(filepath string) *Parser {
// 	return ParserWithConfig(filepath, ParserConfig{
// 		UseAntonymGuard: true,
// 	})
// }

func ParserWithConfig(filepath string, config ParserConfig) *Parser {
	antonyms := make(map[string]string)
	positive := make(map[string]bool)
	negative := make(map[string]bool)
	if config.UseAntonymGuard {
		antonyms, positive, negative = loadAntonyms()
	}

	return &Parser{
		filepath:        filepath,
		useAntonymGuard: config.UseAntonymGuard,
		streamingMode:   false,
		antonymPairs:    antonyms,
		positiveWords:   positive,
		negativeWords:   negative,
		forest:          make(map[string]*TreeNode),
		templates:       []Template{},
		numberPattern:   regexp.MustCompile(`^\d+$`),
		ipPattern:       regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$`),
		pathPattern:     regexp.MustCompile(`^[/\\][\w/\\.-]+$`),
		hexPattern:      regexp.MustCompile(`^0x[a-fA-F0-9]+$`),
		hasDigit:        regexp.MustCompile(`[0-9]`),
		hasLetter:       regexp.MustCompile(`[a-z]`),
		anchorPattern:   regexp.MustCompile(`(?i)^(INFO|WARN|ERROR|FATAL|DEBUG|TRACE|SEVERE)$`),
		tsPattern:       regexp.MustCompile(`[:\-\d]{5,}`),
		syslogPattern:   regexp.MustCompile(`^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+`),
		sessionID:       generateSessionID(),
		startTime:       time.Now(),
		logIDToRaw:      make(map[int]string),
		maxRawRetention: 50000,
	}
}

func generateSessionID() string {
	bytes := make([]byte, 4)
	rand.Read(bytes)
	return hex.EncodeToString(bytes)
}

func (p *Parser) splitHeaderHeuristically(line string) (header string, body string) {
	tokens := strings.Fields(line)
	if len(tokens) < 3 {
		return "", line
	}

	for i := 0; i < len(tokens) && i < 6; i++ {
		cleanToken := strings.Trim(tokens[i], "[](): ")
		if p.anchorPattern.MatchString(cleanToken) {
			// Trim leading/trailing punctuation from the body to fix the "Leading Token" leak
			header = strings.Join(tokens[:i+1], " ")
			body = p.trimLeadingContext(strings.TrimLeft(strings.Join(tokens[i+1:], " "), ":- []()"))
			return header, body
		}
	}

	// TIER 2: Search for Timestamp/PID zone
	lastMetaIdx := -1
	for i := 0; i < len(tokens) && i < 5; i++ {
		if p.tsPattern.MatchString(tokens[i]) {
			lastMetaIdx = i
		}
	}
	if lastMetaIdx != -1 && lastMetaIdx < len(tokens)-1 {
		header = strings.Join(tokens[:lastMetaIdx+1], " ")
		body = p.trimLeadingContext(strings.TrimLeft(strings.Join(tokens[lastMetaIdx+1:], " "), ":- []()"))
		return header, body
	}

	// TIER 3: Intelligent Fallback (First Non-Variable Word)
	for i := 0; i < len(tokens) && i < 5; i++ {
		if !p.isVariable(tokens[i]) {
			header = strings.Join(tokens[:i], " ")
			body = p.trimLeadingContext(strings.Join(tokens[i:], " "))
			return header, body
		}
	}

	return "", line
}

func (p *Parser) trimLeadingContext(body string) string {
	tokens := strings.Fields(body)
	if len(tokens) < 3 {
		return body
	}

	if isContextPrefixToken(tokens[0]) && isContextPrefixToken(tokens[1]) && looksLikeSourceToken(tokens[2]) {
		return strings.Join(tokens[2:], " ")
	}

	if isContextPrefixToken(tokens[0]) && looksLikeSourceToken(tokens[1]) {
		return strings.Join(tokens[2:], " ")
	}

	return body
}

func (p *Parser) GetLogLines() int {
	return p.totalLogs
}

func (p *Parser) Parse() error {
	fmt.Println("Reading and parsing logs...")
	if stat, err := os.Stat(p.filepath); err == nil {
		const largeFileThresholdBytes int64 = 512 * 1024 * 1024
		if stat.Size() >= largeFileThresholdBytes {
			p.streamingMode = true
			p.maxRawRetention = 0
		}
	}

	if p.streamingMode {
		fmt.Println("Large file detected, using memory-safe streaming mode...")
		if err := p.parseStreaming(); err != nil {
			return err
		}
		p.runPostParsePipeline()
		return nil
	}

	logs, err := p.readLogs()
	if err != nil {
		return err
	}
	p.totalLogs = len(logs)
	fmt.Printf("Read %d log entries\n", p.totalLogs)

	fmt.Println("Building parse tree...")
	if len(logs) > 1000000 {
		fmt.Println("Using 3 parallel workers...")
		p.parseParallelWithWorkers(logs, 3)
	} else if len(logs) > 100000 {

		fmt.Println("Using 2 parallel workers...")
		p.parseParallelWithWorkers(logs, 2)
	} else {
		p.parseSequential(logs)
	}
	p.runPostParsePipeline()

	return nil
}

func (p *Parser) runPostParsePipeline() {
	fmt.Println("Extracting templates...")
	p.extractTemplates()

	fmt.Println("Deduplicating identical patterns...")
	p.deduplicateTemplates()

	fmt.Println("Merging templates using semantic similarity (LCS)...")
	mergeThreshold := p.semanticMergeThreshold()
	p.MergeTemplates(mergeThreshold)

	fmt.Printf("Extracted %d templates (after deduplication and semantic merge)\n\n", len(p.templates))
}

func (p *Parser) parseStreaming() error {
	file, err := os.Open(p.filepath)
	if err != nil {
		return fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	buf := make([]byte, 0, 256*1024)
	scanner.Buffer(buf, 1024*1024)

	lineNum := 0
	syslogLikeCount := 0

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if p.syslogPattern.MatchString(line) {
			syslogLikeCount++
		}

		lineNum++
		_, body := p.splitHeaderHeuristically(line)
		tokens := p.tokenize(body)
		normalized := p.normalize(tokens)

		if p.maxRawRetention > 0 && len(p.logIDToRaw) < p.maxRawRetention {
			p.logIDToRaw[lineNum] = line
		}

		p.insertIntoForest(normalized, lineNum)
	}

	if err := scanner.Err(); err != nil {
		return err
	}

	p.totalLogs = lineNum
	if lineNum > 0 {
		p.syslogLike = (syslogLikeCount * 100 / lineNum) >= 20
	}

	fmt.Printf("Read %d log entries\n", p.totalLogs)
	fmt.Println("Building parse tree...")

	return nil
}

// parseSequential processes logs in a single thread (for small datasets)
func (p *Parser) parseSequential(logs []LogEntry) {
	for _, log := range logs {
		if p.maxRawRetention > 0 && len(p.logIDToRaw) < p.maxRawRetention {
			p.logIDToRaw[log.ID] = log.Raw
		}
		normalized := p.normalize(log.Tokens)
		p.insertIntoForest(normalized, log.ID)
	}
}

func (p *Parser) parseParallelWithWorkers(logs []LogEntry, numWorkers int) {
	ptb := NewParallelTreeBuilder(p)
	ptb.numWorkers = numWorkers
	chunks := ptb.splitLogs(logs)

	var wg sync.WaitGroup
	trees := make([]*Parser, len(chunks))

	// Process each chunk in parallel
	for i, chunk := range chunks {
		wg.Add(1)
		go func(workerID int, logChunk []LogEntry) {
			defer wg.Done()

			worker := *p

			worker.forest = make(map[string]*TreeNode)
			worker.templates = []Template{}
			worker.totalLogs = len(logChunk)
			worker.logIDToRaw = make(map[int]string)

			// Process logs using the worker (now has all parent patterns automatically)
			for _, log := range logChunk {
				if worker.maxRawRetention > 0 && len(worker.logIDToRaw) < worker.maxRawRetention {
					worker.logIDToRaw[log.ID] = log.Raw
				}
				normalized := worker.normalize(log.Tokens)
				worker.insertIntoForest(normalized, log.ID)
			}

			trees[workerID] = &worker
		}(i, chunk)
	}

	wg.Wait()

	// Merge all trees
	fmt.Println("Merging parallel trees...")
	ptb.mergeTrees(trees, p)
}

// splitLogs divides logs equally among workers
func (ptb *ParallelTreeBuilder) splitLogs(logs []LogEntry) [][]LogEntry {
	logsPerWorker := len(logs) / ptb.numWorkers
	chunks := make([][]LogEntry, ptb.numWorkers)

	for i := 0; i < ptb.numWorkers; i++ {
		start := i * logsPerWorker
		end := start + logsPerWorker

		if i == ptb.numWorkers-1 {
			end = len(logs)
		}

		chunks[i] = logs[start:end]
	}

	return chunks
}

// mergeTrees combines trees from all workers into the main parser
func (ptb *ParallelTreeBuilder) mergeTrees(trees []*Parser, mainParser *Parser) {
	for _, workerParser := range trees {
		// Merge logIDToRaw
		for logID, rawLog := range workerParser.logIDToRaw {
			mainParser.logIDToRaw[logID] = rawLog
		}

		// Merge the forests properly
		for clusterKey, workerNode := range workerParser.forest {
			if mainNode, exists := mainParser.forest[clusterKey]; exists {
				ptb.mergeTreeNodes(workerNode, mainNode)
			} else {
				mainParser.forest[clusterKey] = workerNode
			}
		}
	}
}

func (ptb *ParallelTreeBuilder) mergeTreeNodes(sourceNode, targetNode *TreeNode) {
	// Copy LogIDs
	targetNode.LogIDs = append(targetNode.LogIDs, sourceNode.LogIDs...)
	targetNode.IsLeaf = targetNode.IsLeaf || sourceNode.IsLeaf

	// Merge children
	for token, sourceChild := range sourceNode.Children {
		if targetChild, exists := targetNode.Children[token]; exists {
			// Child exists, merge recursively
			ptb.mergeTreeNodes(sourceChild, targetChild)
		} else {
			// Child doesn't exist, add it
			targetNode.Children[token] = sourceChild
		}
	}
}

//FILE READING

func (p *Parser) readLogs() ([]LogEntry, error) {
	file, err := os.Open(p.filepath)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	var logs []LogEntry

	scanner := bufio.NewScanner(file)
	buf := make([]byte, 0, 256*1024)
	scanner.Buffer(buf, 1024*1024)

	lineNum := 0
	syslogLikeCount := 0

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if p.syslogPattern.MatchString(line) {
			syslogLikeCount++
		}

		lineNum++
		_, body := p.splitHeaderHeuristically(line)

		logs = append(logs, LogEntry{
			ID:      lineNum,
			Raw:     line,
			Body:    body,
			Tokens:  p.tokenize(body),
			LineNum: lineNum,
		})
	}

	if lineNum > 0 {
		p.syslogLike = (syslogLikeCount * 100 / lineNum) >= 20
	}

	return logs, scanner.Err()
}

//TOKENIZATION & NORMALIZATION

func (p *Parser) tokenize(line string) []string {
	tokens := strings.Fields(line)
	cleaned := make([]string, 0, len(tokens))
	for _, token := range tokens {
		token = strings.Trim(token, "[](),;\"'<>")
		if token != "" {
			cleaned = append(cleaned, token)
		}
	}
	return cleaned
}

func (p *Parser) normalize(tokens []string) []string {
	normalized := make([]string, len(tokens))
	for i, token := range tokens {
		normalized[i] = p.normalizeToken(token)
	}
	return normalized
}

func (p *Parser) normalizeToken(token string) string {
	if key, value, ok := splitKeyValue(token); ok && isLikelyKeyToken(key) {
		if p.isVariable(value) || p.hasDigit.MatchString(value) || len(value) > 5 {
			return key + "=<*>"
		}
		return key + "=" + value
	}

	if p.isVariable(token) {
		return "<*>"
	}

	return token
}

func splitKeyValue(token string) (key string, value string, ok bool) {
	parts := strings.SplitN(token, "=", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	if parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	if strings.HasPrefix(parts[1], "=") {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func isLikelyKeyToken(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		ch := key[i]
		isAlpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
		isDigit := ch >= '0' && ch <= '9'
		if !(isAlpha || isDigit || ch == '_' || ch == '-' || ch == '.') {
			return false
		}
	}
	return true
}

func (p *Parser) isVariable(token string) bool {
	// 1. Pure numbers and core structures only
	if p.numberPattern.MatchString(token) || p.ipPattern.MatchString(token) ||
		p.pathPattern.MatchString(token) || p.hexPattern.MatchString(token) {
		return true
	}

	if p.syslogLike && len(token) == 3 &&
		token[0] >= 'A' && token[0] <= 'Z' &&
		token[1] >= 'a' && token[1] <= 'z' &&
		token[2] >= 'a' && token[2] <= 'z' {
		return true
	}

	// 2. Structural anchors are not variables
	if strings.HasSuffix(token, ":") || strings.HasSuffix(token, "=") {
		letterCount := 0
		digitCount := 0
		for i := 0; i < len(token); i++ {
			if (token[i] >= 'a' && token[i] <= 'z') || (token[i] >= 'A' && token[i] <= 'Z') {
				letterCount++
			} else if token[i] >= '0' && token[i] <= '9' {
				digitCount++
			}
		}
		if letterCount > 0 && letterCount > digitCount {
			return false // It's static text, NOT a variable
		}
	}

	// 3. Namespaces and classes without digits are structural
	if strings.Contains(token, ".") && !p.hasDigit.MatchString(token) {
		return false
	}

	if p.hasDigit.MatchString(token) && p.hasLetter.MatchString(token) {
		if strings.Contains(token, "-") || strings.Contains(token, "_") {
			return true
		}

		if len(token) > 10 {
			return true
		}
	}

	// 4. Emails and dense dotted values
	if strings.Contains(token, "@") {
		return true
	}

	if strings.Count(token, ".") >= 3 {
		return true
	}

	return false
}

// isStructuralToken uses purely lexical rules to identify system components across any language
func isStructuralToken(token string) bool {
	if token == "<*>" {
		return false
	}

	// Rule 1: Anchor Suffix (Keys and assignments)
	if strings.HasSuffix(token, ":") || strings.HasSuffix(token, "=") {
		letterCount := 0
		digitCount := 0
		for i := 0; i < len(token); i++ {
			if (token[i] >= 'a' && token[i] <= 'z') || (token[i] >= 'A' && token[i] <= 'Z') {
				letterCount++
			} else if token[i] >= '0' && token[i] <= '9' {
				digitCount++
			}
		}
		if letterCount > 0 && letterCount > digitCount {
			return true
		}
	}

	// Rule 2: Namespaces (Contains dots, but zero digits)
	hasDigit := false
	for i := 0; i < len(token); i++ {
		if token[i] >= '0' && token[i] <= '9' {
			hasDigit = true
			break
		}
	}
	if strings.Contains(token, ".") && !hasDigit {
		return true
	}

	// Rule 3: CamelCase / PascalCase Identifiers (Mixed case, purely alphabetical)
	hasLower, hasUpper := false, false
	for i := 0; i < len(token); i++ {
		if token[i] >= 'a' && token[i] <= 'z' {
			hasLower = true
		}
		if token[i] >= 'A' && token[i] <= 'Z' {
			hasUpper = true
		}
	}
	if hasLower && hasUpper && !hasDigit {
		return true
	}

	return false
}

func isContextPrefixToken(token string) bool {
	if token == "" || token == "<*>" {
		return false
	}

	if strings.Contains(token, ".") || strings.Contains(token, "/") || strings.Contains(token, "@") {
		return false
	}

	hasLetter := false
	for i := 0; i < len(token); i++ {
		if token[i] >= '0' && token[i] <= '9' {
			return false
		}
		if token[i] >= 'A' && token[i] <= 'Z' {
			if i > 0 {
				return false
			}
			hasLetter = true
		}
		if token[i] >= 'a' && token[i] <= 'z' {
			hasLetter = true
		}
	}

	return hasLetter
}

func looksLikeSourceToken(token string) bool {
	if token == "" || token == "<*>" {
		return false
	}

	if strings.HasSuffix(token, ":") || (strings.Contains(token, "[") && strings.Contains(token, "]")) {
		return true
	}

	if strings.Contains(token, ".") || strings.Contains(token, "::") || strings.Contains(token, "_") {
		return true
	}

	hasLower, hasUpper := false, false
	for i := 0; i < len(token); i++ {
		if token[i] >= 'a' && token[i] <= 'z' {
			hasLower = true
		}
		if token[i] >= 'A' && token[i] <= 'Z' {
			hasUpper = true
		}
	}

	return (hasLower && hasUpper) || (hasUpper && !hasLower)
}

func hasMeaningfulPattern(pattern []string) bool {
	for _, token := range pattern {
		if token != "" && token != "<*>" {
			return true
		}
	}
	return false
}

//TREE OPERATIONS

func newTreeNode(token string) *TreeNode {
	return &TreeNode{
		Token:    token,
		Children: make(map[string]*TreeNode),
		LogIDs:   []int{},
		IsLeaf:   false,
	}
}

// getAllLogIDs recursively gathers all LogIDs from a branch
// This prevents data loss when merging tree nodes
func (p *Parser) getAllLogIDs(node *TreeNode) []int {
	if node == nil {
		return []int{}
	}

	ids := append([]int{}, node.LogIDs...)
	for _, child := range node.Children {
		ids = append(ids, p.getAllLogIDs(child)...)
	}
	return ids
}

func (p *Parser) insertIntoForest(tokens []string, logID int) {
	if len(tokens) == 0 {
		return
	}

	clusterKey := p.chooseClusterKey(tokens)

	// Create cluster if it doesn't exist
	if _, exists := p.forest[clusterKey]; !exists {
		p.forest[clusterKey] = newTreeNode(clusterKey)
	}

	// Insert into the tree starting from cluster root
	current := p.forest[clusterKey]
	for i := 0; i < len(tokens); i++ {
		token := tokens[i]
		if child, exists := current.Children[token]; exists {
			current = child
		} else {
			newNode := newTreeNode(token)
			current.Children[token] = newNode
			current = newNode
		}
	}
	current.IsLeaf = true
	current.LogIDs = append(current.LogIDs, logID)
}

func (p *Parser) chooseClusterKey(tokens []string) string {
	if len(tokens) == 0 {
		return "UNSTRUCTURED"
	}

	searchLimit := min(p.clusterKeySearchLimit(), len(tokens))
	for i := 0; i < searchLimit; i++ {
		token := tokens[i]
		if token == "<*>" {
			continue
		}
		if isStructuralToken(token) || looksLikeSourceToken(token) {
			return token
		}
	}

	for i := 0; i < searchLimit; i++ {
		token := tokens[i]
		if token == "<*>" {
			continue
		}
		if !isContextPrefixToken(token) {
			return token
		}
	}

	if tokens[0] == "<*>" {
		return "UNSTRUCTURED"
	}

	return tokens[0]
}

func (p *Parser) extractTemplates() {
	p.templates = []Template{}

	mergeThreshold := p.compressionThreshold()

	fmt.Println("Compressing forest to reduce template explosion...")
	// Process every tree in the forest
	for _, rootNode := range p.forest {
		p.compressTree(rootNode, 0, mergeThreshold)
		p.extractFromNode(rootNode, []string{})
	}

	fmt.Printf("Extracted %d templates (including %d singletons/doublets for anomaly detection)\n",
		len(p.templates), countSmallTemplates(p.templates))
}

func countSmallTemplates(templates []Template) int {
	count := 0
	for _, t := range templates {
		if len(t.LogIDs) <= 2 {
			count++
		}
	}
	return count
}

func (p *Parser) compressTree(node *TreeNode, depth int, mergeThreshold int) {
	if node == nil || len(node.Children) == 0 {
		return
	}

	for _, child := range node.Children {
		p.compressTree(child, depth+1, mergeThreshold)
	}

	if depth < 1 {
		return
	}

	if len(node.Children) >= mergeThreshold {
		// Preserve structure when branching is mostly static components.
		structuralBranchCount := 0
		for childToken := range node.Children {
			if isStructuralToken(childToken) {
				structuralBranchCount++
			}
		}
		if structuralBranchCount > 0 && (structuralBranchCount*2 >= len(node.Children)) {
			return
		}

		mergedChild := newTreeNode("<*>")
		for _, child := range node.Children {

			if child.IsLeaf {
				mergedChild.LogIDs = append(mergedChild.LogIDs, child.LogIDs...)
				mergedChild.IsLeaf = true
			}
			for token, grandchild := range child.Children {
				if existing, exists := mergedChild.Children[token]; exists {
					p.mergeTreeBranches(grandchild, existing)
				} else {
					mergedChild.Children[token] = grandchild
				}
			}
		}

		node.Children = map[string]*TreeNode{"<*>": mergedChild}
	}
}

// mergeTreeBranches combines two tree nodes, consolidating LogIDs and children
func (p *Parser) mergeTreeBranches(source, target *TreeNode) {
	target.LogIDs = append(target.LogIDs, source.LogIDs...)
	target.IsLeaf = target.IsLeaf || source.IsLeaf

	for token, sourceChild := range source.Children {
		if targetChild, exists := target.Children[token]; exists {
			p.mergeTreeBranches(sourceChild, targetChild)
		} else {
			target.Children[token] = sourceChild
		}
	}
}

func (p *Parser) deduplicateTemplates() {
	beforeCount := len(p.templates)
	merged := []Template{}
	used := make(map[int]bool)

	for i := 0; i < len(p.templates); i++ {
		if used[i] {
			continue
		}

		current := p.templates[i]

		// Find all templates with EXACT SAME pattern
		for j := i + 1; j < len(p.templates); j++ {
			if used[j] {
				continue
			}

			// Check if patterns are EXACTLY identical
			if len(current.Pattern) == len(p.templates[j].Pattern) {
				identical := true
				for k := 0; k < len(current.Pattern); k++ {
					if current.Pattern[k] != p.templates[j].Pattern[k] {
						identical = false
						break
					}
				}

				if identical {
					// Merge identical templates
					current.LogIDs = append(current.LogIDs, p.templates[j].LogIDs...)
					current.Count += p.templates[j].Count
					used[j] = true
				}
			}
		}

		merged = append(merged, current)
		used[i] = true
	}

	p.templates = merged

	if beforeCount > len(p.templates) {
		fmt.Printf("Deduplicated: %d → %d templates (removed %d exact duplicates)\n\n",
			beforeCount, len(p.templates), beforeCount-len(p.templates))
	}
}

func (p *Parser) extractFromNode(node *TreeNode, currentPath []string) {
	if node.IsLeaf {
		// Get sample raw logs (up to 10)
		sampleLogs := []string{}
		lineNumbers := []int{}

		step := 1
		if len(node.LogIDs) > 10 {
			step = len(node.LogIDs) / 10
		}

		for i := 0; i < len(node.LogIDs) && len(sampleLogs) < 10; i += step {
			logID := node.LogIDs[i]
			if raw, ok := p.logIDToRaw[logID]; ok {
				sampleLogs = append(sampleLogs, raw)
				lineNumbers = append(lineNumbers, logID)
			}
		}

		template := Template{
			ID:            len(p.templates) + 1,
			Pattern:       append([]string{}, currentPath...),
			LogIDs:        node.LogIDs,
			Count:         len(node.LogIDs),
			SampleRawLogs: sampleLogs,
			LineNumbers:   lineNumbers,
		}
		if hasMeaningfulPattern(template.Pattern) {
			p.templates = append(p.templates, template)
		}
	}

	for token, child := range node.Children {
		safePath := currentPath[0:len(currentPath):len(currentPath)]
		newPath := append(safePath, token)
		p.extractFromNode(child, newPath)
	}
}

//SEMANTIC GUARD (ANTONYMS & POLARITY)

type PolarityType int

const (
	PolarityNeutral PolarityType = iota
	PolarityPositive
	PolarityNegative
)

func getAntonymFile(filepath string) (map[string]string, map[string]bool, map[string]bool, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return nil, nil, nil, err
	}
	defer file.Close()

	var antonymData struct {
		Positive map[string][]string `json:"positive"`
		Negative map[string][]string `json:"negative"`
	}

	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&antonymData); err != nil {
		return nil, nil, nil, err
	}

	pairs := make(map[string]string)
	positiveWords := make(map[string]bool)
	negativeWords := make(map[string]bool)

	for word, antonyms := range antonymData.Positive {
		positiveWords[word] = true
		if len(antonyms) > 0 {
			pairs[word] = antonyms[0]
			for _, antonym := range antonyms {
				if _, exists := pairs[antonym]; !exists {
					pairs[antonym] = word
				}
				negativeWords[antonym] = true
			}
		}
	}

	for word, antonyms := range antonymData.Negative {
		negativeWords[word] = true
		if len(antonyms) > 0 {
			if _, exists := pairs[word]; !exists {
				pairs[word] = antonyms[0]
			}

			for _, antonym := range antonyms {
				if _, exists := pairs[antonym]; !exists {
					pairs[antonym] = word
				}
				positiveWords[antonym] = true
			}
		}
	}

	return pairs, positiveWords, negativeWords, nil
}

func loadAntonyms() (map[string]string, map[string]bool, map[string]bool) {
	if pairs, positive, negative, err := getAntonymFile("antonyms.json"); err == nil {
		fmt.Printf("Loaded %d antonym pairs (%d positive, %d negative) from antonyms.json\n",
			len(pairs), len(positive), len(negative))
		return pairs, positive, negative
	} else {
		fmt.Printf("⚠ Failed to load antonyms.json: %v\n", err)
		return make(map[string]string),
			make(map[string]bool),
			make(map[string]bool)
	}
}

func (p *Parser) areAntonyms(token1, token2 string) bool {
	if !p.useAntonymGuard {
		return false
	}

	t1, t2 := strings.ToLower(token1), strings.ToLower(token2)
	if antonym, exists := p.antonymPairs[t1]; exists {
		return antonym == t2
	}
	return false
}

//  LCS ALGORITHM (STRUCTURE INDEPENDENCE)

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func lcs(tokens1, tokens2 []string) []string {
	m, n := len(tokens1), len(tokens2)

	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}

	for i := 1; i <= m; i++ {
		for j := 1; j <= n; j++ {
			if tokens1[i-1] == tokens2[j-1] {
				dp[i][j] = dp[i-1][j-1] + 1
			} else {
				dp[i][j] = max(dp[i-1][j], dp[i][j-1])
			}
		}
	}

	result := []string{}
	i, j := m, n
	for i > 0 && j > 0 {
		if tokens1[i-1] == tokens2[j-1] {
			result = append([]string{tokens1[i-1]}, result...)
			i--
			j--
		} else if dp[i-1][j] > dp[i][j-1] {
			i--
		} else {
			j--
		}
	}

	return result
}

func (p *Parser) CalculateDistinguishability(tokens1, tokens2 []string) float64 {
	if len(tokens1) == 0 || len(tokens2) == 0 {
		return 0.0
	}

	if tokens1[0] != "<*>" && tokens2[0] != "<*>" && tokens1[0] != tokens2[0] {
		return 0.0
	}

	// 1. Jaccard Similarity (Vocabulary overlap, order-independent)
	set1, set2 := make(map[string]bool), make(map[string]bool)
	for _, t := range tokens1 {
		set1[t] = true
	}
	for _, t := range tokens2 {
		set2[t] = true
	}
	intersection := 0
	for t := range set1 {
		if set2[t] {
			intersection++
		}
	}
	union := len(set1) + len(set2) - intersection
	jaccard := 0.0
	if union > 0 {
		jaccard = float64(intersection) / float64(union)
	}

	// 2. LCS Similarity (Order preservation)
	lcsLen := len(lcs(tokens1, tokens2))
	lcsSim := (2.0 * float64(lcsLen)) / float64(len(tokens1)+len(tokens2))

	positionScore, maxPosScore := 0.0, 0.0
	minLen := min(len(tokens1), len(tokens2))
	for i := 0; i < minLen; i++ {
		weight := 1.0
		if i == 1 {
			weight = 3.0
		} else if i == 2 {
			weight = 2.0
		}
		maxPosScore += weight
		if tokens1[i] == tokens2[i] {
			positionScore += weight
		}
	}
	positionSim := 0.0
	if maxPosScore > 0 {
		positionSim = positionScore / maxPosScore
	}

	baseScore := (0.5 * lcsSim) + (0.3 * jaccard) + (0.2 * positionSim)

	if p.useAntonymGuard && p.hasAntonymConflict(tokens1, tokens2) {
		return 0.0
	}

	minLen = min(len(tokens1), len(tokens2))
	for i := 0; i < minLen; i++ {
		if tokens1[i] != tokens2[i] {
			if isStructuralToken(tokens1[i]) || isStructuralToken(tokens2[i]) {
				return 0.0 // Reject the merge, keep templates separate
			}
		}
	}

	if len(tokens1) > 0 && len(tokens2) > 0 && tokens1[0] != tokens2[0] &&
		(tokens1[0] == "<*>" || tokens2[0] == "<*>") {
		baseScore -= 0.3
		if baseScore < 0 {
			baseScore = 0
		}
	}

	return baseScore
}

func (p *Parser) hasAntonymConflict(pattern1, pattern2 []string) bool {
	for i := 0; i < len(pattern1) && i < len(pattern2); i++ {
		if p.areAntonyms(pattern1[i], pattern2[i]) {
			return true
		}
	}
	return false
}

func fillWildcards(tokens1, tokens2 []string) []string {
	maxLen := max(len(tokens1), len(tokens2))
	result := make([]string, maxLen)

	for i := 0; i < maxLen; i++ {
		if i >= len(tokens1) || i >= len(tokens2) {
			result[i] = "<*>"
		} else if tokens1[i] == tokens2[i] {

			result[i] = tokens1[i]
		} else {

			result[i] = "<*>"
		}
	}

	return result
}

func (p *Parser) MergeTemplates(threshold float64) {
	fmt.Printf("Merging templates using LCS-based semantic similarity (threshold: %.2f)...\n", threshold)

	if len(p.templates) > 100000 {
		p.MergeTemplatesSampled(threshold)
		return
	}

	merged := []Template{}
	used := make(map[int]bool)

	for i := 0; i < len(p.templates); i++ {
		if used[i] {
			continue
		}

		currentTemplate := p.templates[i]

		isExtremeAnomaly := currentTemplate.Count < 5

		for j := i + 1; j < len(p.templates); j++ {
			if used[j] {
				continue
			}

			otherIsExtremeAnomaly := p.templates[j].Count < 5

			if isExtremeAnomaly != otherIsExtremeAnomaly {
				continue
			}

			distinguishability := p.CalculateDistinguishability(currentTemplate.Pattern, p.templates[j].Pattern)

			if distinguishability >= 0.99 {
				if !p.useAntonymGuard || !p.hasAntonymConflict(currentTemplate.Pattern, p.templates[j].Pattern) {
					currentTemplate.LogIDs = append(currentTemplate.LogIDs, p.templates[j].LogIDs...)
					currentTemplate.Count += p.templates[j].Count
					currentTemplate.Pattern = fillWildcards(currentTemplate.Pattern, p.templates[j].Pattern)
					used[j] = true
					break
				}
			}

			// Semantic similarity above threshold - merge
			if distinguishability >= threshold {
				if !p.useAntonymGuard || !p.hasAntonymConflict(currentTemplate.Pattern, p.templates[j].Pattern) {
					currentTemplate.LogIDs = append(currentTemplate.LogIDs, p.templates[j].LogIDs...)
					currentTemplate.Count += p.templates[j].Count
					currentTemplate.Pattern = fillWildcards(currentTemplate.Pattern, p.templates[j].Pattern)
					used[j] = true
				}
			}
		}

		merged = append(merged, currentTemplate)
		used[i] = true
	}

	for i := range merged {
		merged[i].ID = i + 1
	}

	p.preMergeCount = len(p.templates)
	p.templates = merged

	fmt.Printf("Semantic merge: %d → %d templates (%.1f%% reduction)\n\n",
		p.preMergeCount, len(merged),
		100.0*(float64(p.preMergeCount-len(merged))/float64(p.preMergeCount)))
}

// MergeTemplatesSampled uses sampling to avoid O(n²) explosion on large template sets
func (p *Parser) MergeTemplatesSampled(threshold float64) {
	fmt.Printf("Large template set detected (%d templates)\n", len(p.templates))
	fmt.Println("Using sampling-based merge to avoid quadratic explosion...")

	p.sortTemplatesByFrequency()

	merged := []Template{}
	used := make(map[int]bool)
	sampleSize := 1000

	for i := 0; i < len(p.templates); i++ {
		if used[i] {
			continue
		}

		currentTemplate := p.templates[i]

		// Limit comparisons to avoid O(n²)
		compareLimit := min(i+sampleSize, len(p.templates))

		for j := i + 1; j < compareLimit; j++ {
			if used[j] {
				continue
			}

			distinguishability := p.CalculateDistinguishability(currentTemplate.Pattern, p.templates[j].Pattern)

			if distinguishability >= 0.99 {
				if !p.useAntonymGuard || !p.hasAntonymConflict(currentTemplate.Pattern, p.templates[j].Pattern) {
					currentTemplate.LogIDs = append(currentTemplate.LogIDs, p.templates[j].LogIDs...)
					currentTemplate.Count += p.templates[j].Count
					currentTemplate.Pattern = fillWildcards(currentTemplate.Pattern, p.templates[j].Pattern)
					used[j] = true
					break
				}
			}

			if distinguishability >= threshold {
				if !p.useAntonymGuard || !p.hasAntonymConflict(currentTemplate.Pattern, p.templates[j].Pattern) {
					currentTemplate.LogIDs = append(currentTemplate.LogIDs, p.templates[j].LogIDs...)
					currentTemplate.Count += p.templates[j].Count
					currentTemplate.Pattern = fillWildcards(currentTemplate.Pattern, p.templates[j].Pattern)
					used[j] = true
				}
			}
		}

		merged = append(merged, currentTemplate)
		used[i] = true
	}

	for i := range merged {
		merged[i].ID = i + 1
	}

	p.preMergeCount = len(p.templates)
	p.templates = merged

	fmt.Printf("Sampling-based merge: %d → %d templates (%.1f%% reduction)\n",
		p.preMergeCount, len(merged),
		100.0*(float64(p.preMergeCount-len(merged))/float64(p.preMergeCount)))
	fmt.Printf("(Reduced comparisons via 1K-sample window)\n\n")
}

// sortTemplatesByFrequency sorts templates by log count (descending)
func (p *Parser) sortTemplatesByFrequency() {
	for i := 0; i < len(p.templates); i++ {
		for j := i + 1; j < len(p.templates); j++ {
			if p.templates[j].Count > p.templates[i].Count {
				p.templates[i], p.templates[j] = p.templates[j], p.templates[i]
			}
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (p *Parser) compressionThreshold() int {
	threshold := 2
	if p.totalLogs > 5000 {
		threshold = 3
	}
	if p.totalLogs > 100000 {
		threshold = 4
	}
	if p.totalLogs > 500000 {
		threshold = 5
	}

	if p.syslogLike && threshold > 2 {
		threshold--
	}

	if threshold < 2 {
		threshold = 2
	}

	return threshold
}

func (p *Parser) semanticMergeThreshold() float64 {
	threshold := 0.70
	if p.totalLogs > 500000 {
		threshold = 0.85
	} else if p.totalLogs > 100000 {
		threshold = 0.80
	}

	if p.syslogLike {
		threshold -= 0.05
	}

	if threshold < 0.55 {
		threshold = 0.55
	}
	if threshold > 0.95 {
		threshold = 0.95
	}

	return threshold
}

func (p *Parser) clusterKeySearchLimit() int {
	if p.syslogLike {
		return 8
	}

	return 5
}

// OUTPUT
func (p *Parser) GetTemplates() []Template {
	return p.templates
}

func (p *Parser) SaveTemplates(baseDir string) (string, error) {

	sessionDir := filepath.Join(baseDir, fmt.Sprintf("s_%s_%s", time.Now().Format("20060102_150405"), p.sessionID))
	if err := os.MkdirAll(sessionDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create session directory: %w", err)
	}

	// Save templates.json
	templatesPath := filepath.Join(sessionDir, "templates.json")
	templatesData, err := json.MarshalIndent(p.templates, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal templates: %w", err)
	}
	if err := os.WriteFile(templatesPath, templatesData, 0644); err != nil {
		return "", fmt.Errorf("failed to write templates: %w", err)
	}

	// Save templates.csv
	templatesCSVPath := filepath.Join(sessionDir, "templates.csv")
	csvFile, err := os.Create(templatesCSVPath)
	if err != nil {
		return "", fmt.Errorf("failed to create templates.csv: %w", err)
	}
	defer csvFile.Close()

	writer := csv.NewWriter(csvFile)
	if err := writer.Write([]string{"template_id", "pattern", "count", "log_ids", "line_numbers", "sample_raw_logs"}); err != nil {
		return "", fmt.Errorf("failed to write templates.csv header: %w", err)
	}

	for _, t := range p.templates {
		record := []string{
			strconv.Itoa(t.ID),
			strings.Join(t.Pattern, " "),
			strconv.Itoa(t.Count),
			joinIntSlice(t.LogIDs),
			joinIntSlice(t.LineNumbers),
			strings.Join(t.SampleRawLogs, " | "),
		}
		if err := writer.Write(record); err != nil {
			return "", fmt.Errorf("failed to write templates.csv row: %w", err)
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return "", fmt.Errorf("failed to flush templates.csv: %w", err)
	}

	// Creates and save metadata.json
	duration := time.Since(p.startTime).Milliseconds()
	reductionRate := 0.0
	if p.preMergeCount > 0 {
		reductionRate = 100.0 * float64(p.preMergeCount-len(p.templates)) / float64(p.preMergeCount)
	}

	metadata := SessionMetadata{
		SessionID:      p.sessionID,
		Timestamp:      p.startTime,
		InputFile:      p.filepath,
		TotalLogs:      p.totalLogs,
		TemplateCount:  p.preMergeCount,
		MergedCount:    len(p.templates),
		ReductionRate:  reductionRate,
		MergeThreshold: 0.7,
		DurationMs:     duration,
	}

	metadataPath := filepath.Join(sessionDir, "metadata.json")
	metadataData, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal metadata: %w", err)
	}
	if err := os.WriteFile(metadataPath, metadataData, 0644); err != nil {
		return "", fmt.Errorf("failed to write metadata: %w", err)
	}

	return sessionDir, nil
}

func joinIntSlice(values []int) string {
	if len(values) == 0 {
		return ""
	}
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, " ")
}

func (p *Parser) GetSessionID() string {
	return p.sessionID
}

func (p *Parser) PrintSummary() {
	fmt.Println(strings.Repeat("=", 60))
	fmt.Println("PARSING SUMMARY")
	fmt.Println(strings.Repeat("=", 60))
	fmt.Printf("Total Templates: %d\n\n", len(p.templates))

	fmt.Println("Top Templates by Frequency:")
	fmt.Println(strings.Repeat("-", 60))

	count := 10
	if len(p.templates) < 10 {
		count = len(p.templates)
	}

	for i := 0; i < count; i++ {
		t := p.templates[i]
		pattern := strings.Join(t.Pattern, " ")
		fmt.Printf("%2d. [%4d logs] %s\n", i+1, t.Count, pattern)
	}

	fmt.Println(strings.Repeat("=", 60))
}

// PrintTree prints the tree structure
func (p *Parser) PrintTree() {
	fmt.Println("\nForest Structure:")
	fmt.Println(strings.Repeat("-", 60))
	for clusterKey, rootNode := range p.forest {
		fmt.Printf("Cluster: %s\n", clusterKey)
		p.printNode(rootNode, "", true)
	}
	fmt.Println(strings.Repeat("-", 60))
}

func (p *Parser) printNode(node *TreeNode, prefix string, isLast bool) {
	if node == nil {
		return
	}
	marker := "├── "
	if isLast {
		marker = "└── "
	}

	leafMarker := ""
	if node.IsLeaf {
		leafMarker = fmt.Sprintf(" [%d logs]", len(node.LogIDs))
	}

	fmt.Printf("%s%s%s%s\n", prefix, marker, node.Token, leafMarker)

	childPrefix := prefix
	if isLast {
		childPrefix += "    "
	} else {
		childPrefix += "│   "
	}

	childCount := len(node.Children)
	i := 0
	for _, child := range node.Children {
		i++
		p.printNode(child, childPrefix, i == childCount)
	}
}

func (p *Parser) GetStats() map[string]interface{} {
	totalLogs := 0
	for _, t := range p.templates {
		totalLogs += t.Count
	}

	avgLogs := 0.0
	if len(p.templates) > 0 {
		avgLogs = float64(totalLogs) / float64(len(p.templates))
	}

	return map[string]interface{}{
		"total_templates":       len(p.templates),
		"total_logs":            totalLogs,
		"avg_logs_per_template": avgLogs,
	}
}
