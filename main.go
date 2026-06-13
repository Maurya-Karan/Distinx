package main

import (
	"flag"
	"fmt"
	"log"
	"logpass/parser"
	"os"
	"time"
)

func main() {
	inputFile := flag.String("input", "", "Input log file path (required)")
	outputDir := flag.String("output", "output", "Output directory for session-based results")
	showTree := flag.Bool("tree", false, "Show tree structure")
	antonym := flag.Bool("antonym", true, "Enable antonym/polarity guard during semantic merge")
	flag.Parse()

	if *inputFile == "" {
		fmt.Println(" Error: -input flag is required")
		fmt.Println("\nUsage: go run main.go -input <logfile>")
		fmt.Println("\nOptions:")
		flag.PrintDefaults()
		os.Exit(1)
	}
	start := time.Now()
	p := parser.ParserWithConfig(*inputFile, parser.ParserConfig{
		UseAntonymGuard: *antonym,
	})

	fmt.Printf("Session ID: %s\n\n", p.GetSessionID())
	if err := p.Parse(); err != nil {
		log.Fatalf(" Parsing failed: %v\n", err)
	}

	fmt.Println("\nTemplates extracted and merged")
	fmt.Printf("   Total templates: %d\n", len(p.GetTemplates()))

	if *showTree {
		p.PrintTree()
	}

	p.PrintSummary()

	sessionDir, err := p.SaveTemplates(*outputDir)
	if err != nil {
		log.Fatalf(" Failed to save templates: %v\n", err)
	}
	duration := time.Since(start)
	fmt.Printf("Execution Time : %v (%.2f logs/sec)\n", duration, float64(p.GetLogLines())/duration.Seconds())
	fmt.Printf("\n Session saved to: %s\n", sessionDir)
	fmt.Printf("   templates.json - %d templates\n", len(p.GetTemplates()))
	fmt.Printf("   metadata.json - session info\n")

	stats := p.GetStats()
	fmt.Println("\n Statistics:")
	fmt.Printf("   Total Templates: %v\n", stats["total_templates"])
	fmt.Printf("   Total Logs: %v\n", stats["total_logs"])
	fmt.Printf("   Avg Logs/Template: %.2f\n", stats["avg_logs_per_template"])
	fmt.Println()
}
