package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/blevesearch/bleve/v2"
	"github.com/robfig/cron/v3"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type Config struct {
	DataDir       string
	Sources       []string
	CheckInterval string
	APIKeys       map[string]string
	NotifyWebhook string
	Severity      string
}

type Breach struct {
	Name         string    `json:"name"`
	Title        string    `json:"title"`
	Domain       string    `json:"domain"`
	BreachDate   string    `json:"breach_date"`
	AddedDate    string    `json:"added_date"`
	ModifiedDate string    `json:"modified_date"`
	PwnCount     int       `json:"pwn_count"`
	Description  string    `json:"description"`
	DataClasses  []string  `json:"data_classes"`
	IsVerified   bool      `json:"is_verified"`
	IsFabricated bool      `json:"is_fabricated"`
	IsSensitive  bool      `json:"is_sensitive"`
	IsRetired    bool      `json:"is_retired"`
	IsSpamList   bool      `json:"is_spam_list"`
	LogoPath     string    `json:"logo_path"`
}

type MonitoredTarget struct {
	Identifier string   `json:"identifier"`
	Type       string   `json:"type"`
	Tags       []string `json:"tags"`
	AddedAt    string   `json:"added_at"`
}

type MatchResult struct {
	Target      MonitoredTarget `json:"target"`
	Breach      Breach          `json:"breach"`
	MatchedAt   string          `json:"matched_at"`
	DataClasses []string        `json:"data_classes"`
}

var cfg Config
var index bleve.Index
var targets []MonitoredTarget
var mu sync.RWMutex

var rootCmd = &cobra.Command{
	Use:   "breach-monitor",
	Short: "Data breach monitoring and alerting",
	Long:  "Monitor email addresses, domains, and usernames for data breach exposure",
}

var addCmd = &cobra.Command{
	Use:   "add [identifier]",
	Short: "Add a target to monitor",
	Args:  cobra.ExactArgs(1),
	Run:   runAdd,
}

var removeCmd = &cobra.Command{
	Use:   "remove [identifier]",
	Short: "Remove a monitored target",
	Args:  cobra.ExactArgs(1),
	Run:   runRemove,
}

var listCmd = &cobra.Command{
	Use:   "list",
	Short: "List monitored targets",
	Run:   runList,
}

var checkCmd = &cobra.Command{
	Use:   "check",
	Short: "Check all targets against breach database",
	Run:   runCheck,
}

var daemonCmd = &cobra.Command{
	Use:   "daemon",
	Short: "Run continuous monitoring daemon",
	Run:   runDaemon,
}

var importCmd = &cobra.Command{
	Use:   "import [file]",
	Short: "Import breach data from HaveIBeenPwned format",
	Args:  cobra.ExactArgs(1),
	Run:   runImport,
}

func init() {
	cobra.OnInitialize(initConfig)

	rootCmd.PersistentFlags().StringVar(&cfg.DataDir, "data-dir", "./data", "Data directory")
	rootCmd.PersistentFlags().StringSliceVar(&cfg.Sources, "sources", []string{"hibp"}, "Breach data sources")
	rootCmd.PersistentFlags().StringVar(&cfg.CheckInterval, "interval", "24h", "Check interval (e.g., 1h, 24h)")
	rootCmd.PersistentFlags().StringToStringVar(&cfg.APIKeys, "api-keys", map[string]string{}, "API keys (hibp=key)")
	rootCmd.PersistentFlags().StringVar(&cfg.NotifyWebhook, "webhook", "", "Webhook URL for notifications")
	rootCmd.PersistentFlags().StringVar(&cfg.Severity, "severity", "high", "Minimum severity to alert (low, medium, high, critical)")

	rootCmd.AddCommand(addCmd, removeCmd, listCmd, checkCmd, daemonCmd, importCmd)

	viper.BindPFlags(rootCmd.PersistentFlags())
}

func initConfig() {
	viper.SetConfigName("config")
	viper.SetConfigType("yaml")
	viper.AddConfigPath(".")
	viper.AddConfigPath(cfg.DataDir)
	viper.ReadInConfig()

	os.MkdirAll(cfg.DataDir, 0755)
	initIndex()
	loadTargets()
}

func initIndex() {
	indexPath := filepath.Join(cfg.DataDir, "breaches.bleve")
	mapping := bleve.NewIndexMapping()
	docMapping := bleve.NewDocumentMapping()
	docMapping.AddFieldMappingsAt("name", bleve.NewTextFieldMapping())
	docMapping.AddFieldMappingsAt("domain", bleve.NewTextFieldMapping())
	docMapping.AddFieldMappingsAt("description", bleve.NewTextFieldMapping())
	docMapping.AddFieldMappingsAt("data_classes", bleve.NewTextFieldMapping())
	mapping.DefaultMapping = docMapping

	var err error
	index, err = bleve.Open(indexPath)
	if err == bleve.ErrorIndexPathDoesNotExist {
		index, err = bleve.New(indexPath, mapping)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Index init failed: %v\n", err)
		os.Exit(1)
	}
}

func loadTargets() {
	targetsPath := filepath.Join(cfg.DataDir, "targets.json")
	data, err := os.ReadFile(targetsPath)
	if err == nil {
		json.Unmarshal(data, &targets)
	}
}

func saveTargets() {
	targetsPath := filepath.Join(cfg.DataDir, "targets.json")
	data, _ := json.MarshalIndent(targets, "", "  ")
	os.WriteFile(targetsPath, data, 0644)
}

func runAdd(cmd *cobra.Command, args []string) {
	identifier := args[0]
	targetType := detectType(identifier)

	mu.Lock()
	defer mu.Unlock()

	for _, t := range targets {
		if t.Identifier == identifier {
			fmt.Printf("Target already monitored: %s\n", identifier)
			return
		}
	}

	targets = append(targets, MonitoredTarget{
		Identifier: identifier,
		Type:       targetType,
		Tags:       []string{},
		AddedAt:    time.Now().Format(time.RFC3339),
	})
	saveTargets()
	fmt.Printf("Added target: %s (%s)\n", identifier, targetType)
}

func runRemove(cmd *cobra.Command, args []string) {
	identifier := args[0]

	mu.Lock()
	defer mu.Unlock()

	for i, t := range targets {
		if t.Identifier == identifier {
			targets = append(targets[:i], targets[i+1:]...)
			saveTargets()
			fmt.Printf("Removed target: %s\n", identifier)
			return
		}
	}
	fmt.Printf("Target not found: %s\n", identifier)
}

func runList(cmd *cobra.Command, args []string) {
	mu.RLock()
	defer mu.RUnlock()

	if len(targets) == 0 {
		fmt.Println("No targets monitored")
		return
	}

	fmt.Printf("%-40s %-10s %s\n", "IDENTIFIER", "TYPE", "ADDED")
	fmt.Println(strings.Repeat("-", 80))
	for _, t := range targets {
		fmt.Printf("%-40s %-10s %s\n", t.Identifier, t.Type, t.AddedAt[:10])
	}
}

func runCheck(cmd *cobra.Command, args []string) {
	mu.RLock()
	currentTargets := make([]MonitoredTarget, len(targets))
	copy(currentTargets, targets)
	mu.RUnlock()

	fmt.Printf("Checking %d targets...\n", len(currentTargets))

	results := checkTargets(currentTargets)

	if len(results) > 0 {
		fmt.Printf("\nFound %d matches:\n", len(results))
		for _, r := range results {
			fmt.Printf("  [%s] %s -> %s (%s)\n", r.MatchedAt[:10], r.Target.Identifier, r.Breach.Name, strings.Join(r.DataClasses, ", "))
		}
		if cfg.NotifyWebhook != "" {
			sendWebhook(results)
		}
	} else {
		fmt.Println("No matches found")
	}
}

func runDaemon(cmd *cobra.Command, args []string) {
	c := cron.New()
	interval := cfg.CheckInterval

	_, err := c.AddFunc("@every "+interval, func() {
		fmt.Printf("[%s] Running scheduled check...\n", time.Now().Format(time.RFC3339))
		runCheck(cmd, args)
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Cron error: %v\n", err)
		os.Exit(1)
	}

	c.Start()
	fmt.Printf("Daemon started, checking every %s\n", interval)

	sig := make(chan os.Signal, 1)
	<-sig
	c.Stop()
	fmt.Println("Daemon stopped")
}

func runImport(cmd *cobra.Command, args []string) {
	file := args[0]
	fmt.Printf("Importing breach data from %s...\n", file)

	data, err := os.ReadFile(file)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Read failed: %v\n", err)
		return
	}

	var breaches []Breach
	if err := json.Unmarshal(data, &breaches); err != nil {
		fmt.Fprintf(os.Stderr, "Parse failed: %v\n", err)
		return
	}

	batch := index.NewBatch()
	for _, b := range breaches {
		batch.Index(b.Name, b)
	}
	index.Batch(batch)

	fmt.Printf("Imported %d breaches\n", len(breaches))
}

func detectType(identifier string) string {
	if strings.Contains(identifier, "@") {
		return "email"
	}
	if strings.Contains(identifier, ".") && !strings.Contains(identifier, " ") {
		return "domain"
	}
	return "username"
}

func checkTargets(targets []MonitoredTarget) []MatchResult {
	var results []MatchResult
	var wg sync.WaitGroup
	resultChan := make(chan MatchResult, len(targets))

	for _, target := range targets {
		wg.Add(1)
		go func(t MonitoredTarget) {
			defer wg.Done()
			matches := searchBreaches(t)
			for _, m := range matches {
				resultChan <- m
			}
		}(target)
	}

	go func() {
		wg.Wait()
		close(resultChan)
	}()

	for r := range resultChan {
		results = append(results, r)
	}

	return results
}

func searchBreaches(target MonitoredTarget) []MatchResult {
	var results []MatchResult

	query := bleve.NewMatchQuery(target.Identifier)
	query.Field = "name"
	searchReq := bleve.NewSearchRequest(query)
	searchReq.Size = 100

	searchResult, err := index.Search(searchReq)
	if err != nil {
		return results
	}

	for _, hit := range searchResult.Hits {
		var breach Breach
		if err := json.Unmarshal([]byte(hit.Fields["_source"].(string)), &breach); err != nil {
			continue
		}

		dataClasses := matchDataClasses(target, breach)
		if len(dataClasses) > 0 {
			results = append(results, MatchResult{
				Target:      target,
				Breach:      breach,
				MatchedAt:   time.Now().Format(time.RFC3339),
				DataClasses: dataClasses,
			})
		}
	}

	return results
}

func matchDataClasses(target MonitoredTarget, breach Breach) []string {
	var matched []string
	identifier := strings.ToLower(target.Identifier)

	for _, class := range breach.DataClasses {
		classLower := strings.ToLower(class)
		if strings.Contains(classLower, "email") && target.Type == "email" {
			matched = append(matched, class)
		} else if strings.Contains(classLower, "username") && target.Type == "username" {
			matched = append(matched, class)
		} else if strings.Contains(classLower, "domain") && target.Type == "domain" {
			matched = append(matched, class)
		} else if target.Type == "email" && (strings.Contains(classLower, "email") || strings.Contains(classLower, "address")) {
			matched = append(matched, class)
		}
	}

	return matched
}

func sendWebhook(results []MatchResult) {
	payload := map[string]interface{}{
		"timestamp": time.Now().Format(time.RFC3339),
		"matches":   len(results),
		"results":   results,
	}

	data, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", cfg.NotifyWebhook, strings.NewReader(string(data)))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("Webhook failed: %v\n", err)
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}