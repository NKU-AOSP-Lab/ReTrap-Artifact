// Package main provides a DNS evaluation tool for querying and measuring DNS response rates.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"retrap/xdns"
	"time"
)

func main() {
	// Parse command-line flags for evaluation parameters
	domainPtr := flag.String("domain", "", "[Required] Domain to query")
	ipPtr := flag.String("ip", "", "[Required] IP address of the DNS server")
	typePtr := flag.String("type", "A", "[Optional] DNS record type")
	ratePtr := flag.Int("rate", 10, "[Optional] Query rate (QPS)")
	durationPtr := flag.Int("duration", 60, "[Optional] Duration of the evaluation in seconds")
	domainDepthPtr := flag.Int("depth", 1, "[Optional] Depth of the domain (number of subdomains)")
	subdomainPtr := flag.String("subdomain", "w", "[Optional] Subdomain to use for depth")
	timeoutPtr := flag.Int("timeout", 5, "[Optional] Query timeout in seconds")
	recordLocationPtr := flag.String("record_location", "/usr/local/data", "[Optional] Location to record results")
	recordFilenamePtr := flag.String("record_filename", "rate.csv", "[Optional] Filename to record results")
	appendPtr := flag.Bool("append", false, "[Optional] Append to existing record file if true")
	parsePtree := flag.Bool("parse", false, "[Optional] Parse the response packet for each query")
	schedulePtr := flag.String("schedule", "steady", "[Optional] Query schedule: steady or burst")
	flag.Parse()

	// Show usage if domain is not provided
	if *domainPtr == "" {
		flag.Usage()
		return
	}

	// Build the query domain name with the specified depth. Every query uses
	// a fresh name (the per-query counter is substituted for %d), so each
	// query is a cache miss unless the same name was queried before.
	qName := fmt.Sprintf("%s.%s-%s", *subdomainPtr, "%d", *domainPtr)
	qDepth := *domainDepthPtr
	for i := 1; i < qDepth; i++ {
		qName = "w." + qName
	}

	// Convert record type string to internal type
	qType := xdns.DNSTypeStringToType(*typePtr)
	qLoad := int(*ratePtr)
	if qLoad <= 0 {
		fmt.Fprintf(os.Stderr, "Invalid --rate=%d: rate must be positive\n", qLoad)
		os.Exit(1)
	}
	if *schedulePtr != "steady" && *schedulePtr != "burst" {
		fmt.Fprintf(os.Stderr, "Invalid --schedule=%s: expected steady or burst\n", *schedulePtr)
		os.Exit(1)
	}
	evalDuration := time.Duration(*durationPtr) * time.Second

	// Prepare evaluator configuration
	var conf = EvaluatorConfig{
		QueryerConfig: QueryerConfig{
			QueryFormat: qName,       // Query domain format
			IsFormatted: true,        // The per-query counter is substituted for %d
			IsParse:     *parsePtree, // Whether to parse response packets
			QueryType:   int(qType),  // DNS record type

			QueryLoad:   qLoad,           // Query rate (QPS)
			QueryPeriod: 1 * time.Second, // Query period
			Schedule:    *schedulePtr,    // Query scheduling mode
			QueryAddress: net.UDPAddr{ // DNS server address
				IP:   net.ParseIP(*ipPtr),
				Port: 53,
			},
			Timeout:     time.Duration(*timeoutPtr) * time.Second, // Query timeout
			DynamicPort: 49152,                                    // Source port for queries
			LogWriter:   os.Stdout,                                // Log output
		},
		RecorderConfig: RecorderConfig{
			RecordLocation: fmt.Sprint(*recordLocationPtr), // Directory for recording results
			DatafileName:   *recordFilenamePtr,             // Output CSV file name
			Append:         *appendPtr,                     // Append to existing file if true
			LogWriter:      os.Stdout,                      // Log output
		},
		LogWriter:          os.Stdout,    // General log output
		EvaluationDuration: evalDuration, // Duration of the evaluation
	}

	// Create evaluator with configuration
	evaluator := NewEvaluator(conf)

	// Print evaluation start info
	fmt.Printf("Starting evaluation: Domain=%s, Depth=%d, Rate=%d QPS, Duration=%d seconds\n",
		*domainPtr, qDepth, *ratePtr, *durationPtr)

	// Start evaluation in a separate goroutine
	evaluator.Start()

	// Print evaluation stop info
	fmt.Printf("Rate: %d, Evaluation stopped\n", *ratePtr)
}
