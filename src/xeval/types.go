package main

import "time"

// BatchResult is the result of a batch of queries
type BatchResult struct {
	Batch int

	QueryTime  time.Time
	TotalCount int

	ConnectFailCount int
	TimeoutCount     int
	ParseErrorCount  int
	ServfailCount    int
	SuccessCount     int

	AvgDelay time.Duration
}

// QueryResult is the result of a single query
type QueryResult struct {
	QueryTime time.Time

	IsTimeout     bool
	IsConnectFail bool
	IsServfail    bool
	IsParseError  bool
	IsSuccess     bool

	ResponseTime time.Time
	Delay        time.Duration
}
