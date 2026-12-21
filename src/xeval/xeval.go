// Package main rovides DNS evaluation logic for querying and recording DNS performance.
package main

import (
	"io"
	"log"
	"sync"
	"time"
)

// EvaluatorConfig holds configuration for the DNS evaluator, including query and record settings.
type EvaluatorConfig struct {
	QueryerConfig  QueryerConfig  // Configuration for the queryer
	RecorderConfig RecorderConfig // Configuration for the recorder

	LogWriter          io.Writer     // Writer for logging output
	EvaluationDuration time.Duration // Duration of the evaluation
}

// Evaluator coordinates DNS querying and result recording.
type Evaluator struct {
	conf EvaluatorConfig // Evaluator configuration

	logger *log.Logger // Logger for output

	queryer  Queryer  // Queryer instance
	recorder Recorder // Recorder instance
}

// NewEvaluator creates a new Evaluator with the provided configuration.
func NewEvaluator(conf EvaluatorConfig) *Evaluator {
	logger := log.New(conf.LogWriter, "Evaluator: ", log.LstdFlags)

	queryer := NewQueryer(conf.QueryerConfig)
	recorder := NewRecorder(conf.RecorderConfig)

	return &Evaluator{
		conf: conf,

		logger:   logger,
		queryer:  *queryer,
		recorder: *recorder,
	}
}

// Start begins the DNS evaluation process, launching the queryer and recording results for each batch.
func (e *Evaluator) Start() {
	batchChan := make(chan BatchResult)

	e.logger.Printf("Evaluation started\n")

	wg := sync.WaitGroup{}
	wg.Add(int(e.conf.EvaluationDuration / e.conf.QueryerConfig.QueryPeriod))

	// Start the queryer in a separate goroutine, passing results to batchChan
	go func() {
		for batch := 0; batch < int(e.conf.EvaluationDuration/e.conf.QueryerConfig.QueryPeriod); batch++ {
			go e.queryer.BatchQuery(batch, batchChan)
			time.Sleep(e.conf.QueryerConfig.QueryPeriod)
		}
	}()

	// Process each batch result received from the queryer
	go func() {
		for batch := range batchChan {
			e.logger.Printf("Query batch %d: Success: %d, Timeout: %d, Servfail: %d, ConnectFail: %d, ParseError: %d, Avg delay: %.2f(sec)\n",
				batch.Batch, batch.SuccessCount, batch.TimeoutCount, batch.ServfailCount, batch.ConnectFailCount, batch.ParseErrorCount, batch.AvgDelay.Seconds())

			// Record the evaluation result asynchronously
			e.recorder.Record(batch)
			wg.Done()
		}
	}()

	wg.Wait()
}
