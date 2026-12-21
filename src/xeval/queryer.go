package main

import (
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"sync"
	"time"

	"retrap/xdns"
)

// QueryerConfig is the configuration for the Queryer
type QueryerConfig struct {
	// QueryFormat is the format string of the query domain name
	QueryFormat string
	IsFormatted bool
	IsParse     bool

	// QueryType is the type of the query
	QueryType int
	// QueryLoad is the number of queries in each batch
	QueryLoad int
	// QueryPeriod is the time interval between two batches
	QueryPeriod time.Duration
	// Schedule controls how queries are issued inside each period: steady or burst
	Schedule string
	// QueryAddr is the address of the DNS server
	QueryAddress net.UDPAddr
	// QueryTimeout is the timeout for each query
	Timeout time.Duration
	// DynamicPort is the start port number for the query
	DynamicPort int

	// LogWriter is the writer for the logger
	LogWriter io.Writer
}

// Queryer is the struct for the queryer
type Queryer struct {
	queryFormat  string
	isFormatted  bool
	isParse      bool
	queryType    int
	queryLoad    int
	queryPeriod  time.Duration
	schedule     string
	queryAddr    net.UDPAddr
	queryTimeout time.Duration
	dynamicPort  int

	logger *log.Logger
}

// NewQueryer creates a new Queryer
func NewQueryer(conf QueryerConfig) *Queryer {
	logger := log.New(conf.LogWriter, "Queryer: ", log.LstdFlags)

	return &Queryer{
		queryFormat:  conf.QueryFormat,
		isFormatted:  conf.IsFormatted,
		isParse:      conf.IsParse,
		queryType:    conf.QueryType,
		queryLoad:    conf.QueryLoad,
		queryPeriod:  conf.QueryPeriod,
		schedule:     conf.Schedule,
		queryAddr:    conf.QueryAddress,
		queryTimeout: conf.Timeout,
		dynamicPort:  conf.DynamicPort,

		logger: logger,
	}
}

// send sends a query to the DNS server
func (q *Queryer) Query(index int, qryChan chan QueryResult) {
	txid := uint16(rand.Intn(65535))

	var qry xdns.DNSMessage
	if q.isFormatted {
		qry = xdns.DNSMessage{
			Header: xdns.DNSHeader{
				ID:      txid,
				QR:      false,
				OpCode:  xdns.DNSOpCodeQuery,
				AA:      false,
				TC:      false,
				RD:      true,
				RA:      false,
				Z:       0b00000010,
				RCode:   xdns.DNSResponseCodeNoErr,
				QDCount: 1,
				ANCount: 0,
				NSCount: 0,
				ARCount: 0,
			},
			Question: []xdns.DNSQuestion{
				{
					Name:  fmt.Sprintf(q.queryFormat, index),
					Type:  xdns.DNSType(q.queryType),
					Class: xdns.DNSClassIN,
				},
			},
		}
	} else {
		qry = xdns.DNSMessage{
			Header: xdns.DNSHeader{
				ID:      txid,
				QR:      false,
				OpCode:  xdns.DNSOpCodeQuery,
				AA:      false,
				TC:      false,
				RD:      true,
				RA:      false,
				Z:       0b00000010,
				RCode:   xdns.DNSResponseCodeNoErr,
				QDCount: 1,
				ANCount: 0,
				NSCount: 0,
				ARCount: 0,
			},
			Question: []xdns.DNSQuestion{
				{
					Name:  q.queryFormat,
					Type:  xdns.DNSType(q.queryType),
					Class: xdns.DNSClassIN,
				},
			},
		}
	}

	queryResult := QueryResult{
		IsConnectFail: true,
		Delay:         time.Duration(0),
	}

	conn, err := net.DialUDP("udp", nil, &q.queryAddr)
	if err != nil {
		q.logger.Println("Queryer: Error dialing UDP: ", err)
		qryChan <- queryResult
		return
	}
	conn.SetDeadline(time.Now().Add(q.queryTimeout))

	defer conn.Close()
	msgBytes := qry.Encode()

	_, err = conn.Write(msgBytes)
	if err != nil {
		q.logger.Println("Queryer: Error writing UDP: ", err)
		qryChan <- queryResult
		return
	}

	queryResult.QueryTime = time.Now()

	buf := make([]byte, 65535)
	len, _, err := conn.ReadFromUDP(buf)

	respBytes := buf[:len]
	queryResult.ResponseTime = time.Now()
	queryResult.Delay = queryResult.ResponseTime.Sub(queryResult.QueryTime)

	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			queryResult.IsConnectFail = false
			queryResult.IsTimeout = true
			qryChan <- queryResult
			return
		} else {
			q.logger.Println("Queryer: Error reading UDP: ", err)
			qryChan <- queryResult
			return
		}
	} else {
		queryResult.IsConnectFail = false

		if q.isParse {
			response := xdns.DNSMessage{}
			_, err = response.DecodeFromBuffer(respBytes, 0)
			if err != nil {
				queryResult.IsParseError = true
				q.logger.Println("Queryer: Error decoding UDP response: ", err)
				qryChan <- queryResult
				return
			}
			if response.Header.RCode != xdns.DNSResponseCodeNoErr && response.Header.RCode != xdns.DNSResponseCodeNXDomain {
				queryResult.IsServfail = true
				qryChan <- queryResult
				return
			} else {
				queryResult.IsSuccess = true
				qryChan <- queryResult
				return
			}
		} else {
			queryResult.IsSuccess = true
			qryChan <- queryResult
			return
		}
	}
	// SHOULD NOT REACH HERE
	panic("unreachable")
}

// query queries the DNS server
func (q *Queryer) BatchQuery(batch int, batchChan chan BatchResult) {
	qryChan := make(chan QueryResult, q.queryLoad)

	var wg sync.WaitGroup
	startTime := time.Now()

	syncQuery := func(i int) {
		defer wg.Done()
		q.Query(i, qryChan)
	}
	if q.schedule == "burst" {
		for i := 0; i < q.queryLoad; i++ {
			wg.Add(1)
			go syncQuery(batch*q.queryLoad + i)
		}
	} else {
		interval := q.queryPeriod / time.Duration(q.queryLoad)
		for i := 0; i < q.queryLoad; i++ {
			launchAt := startTime.Add(time.Duration(i) * interval)
			if sleepFor := time.Until(launchAt); sleepFor > 0 {
				time.Sleep(sleepFor)
			}
			wg.Add(1)
			go syncQuery(batch*q.queryLoad + i)
		}
	}

	batchResult := BatchResult{
		Batch:     batch,
		QueryTime: startTime,
	}

	wg.Wait()

	if len(qryChan) != q.queryLoad {
		panic("Queryer: Mismatched query count")
	}

	batchResult.TotalCount = len(qryChan)

	q.logger.Printf("Query batch %d: Total: %d\n", batch, batchResult.TotalCount)

	for i := 0; i < batchResult.TotalCount; i++ {
		queryResult := <-qryChan

		if queryResult.IsConnectFail {
			batchResult.ConnectFailCount++
		} else if queryResult.IsTimeout {
			batchResult.TimeoutCount++
			batchResult.AvgDelay += q.queryTimeout
		} else if queryResult.IsParseError {
			batchResult.ParseErrorCount++
			batchResult.AvgDelay += queryResult.Delay
		} else if queryResult.IsServfail {
			batchResult.ServfailCount++
			batchResult.AvgDelay += queryResult.Delay
		} else if queryResult.IsSuccess {
			batchResult.SuccessCount++
			batchResult.AvgDelay += queryResult.Delay
		}

	}

	if batchResult.TotalCount > batchResult.ConnectFailCount {
		batchResult.AvgDelay /= time.Duration(batchResult.TotalCount - batchResult.ConnectFailCount)
	}

	batchChan <- batchResult
}
