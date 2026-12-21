package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"
)

// RecorderConfig is the configuration for the Recorder
type RecorderConfig struct {
	// RecordLocation is the location to record the records
	RecordLocation string
	DatafileName   string
	Append         bool
	ShowTypes      bool

	// LogWriter is the writer for the logger
	LogWriter io.Writer
}

type Recorder struct {
	recordLocation string
	datafileName   string

	logger *log.Logger

	writer    *bufio.Writer
	mu        *sync.Mutex
	hasHeader bool
	showTypes bool
}

func NewRecorder(conf RecorderConfig) *Recorder {
	logger := log.New(conf.LogWriter, "Recorder: ", log.LstdFlags)

	// Create record location if not exists
	if _, err := os.Stat(conf.RecordLocation); os.IsNotExist(err) {
		err := os.MkdirAll(conf.RecordLocation, 0755)
		if err != nil {
			logger.Panicf("Error creating record location %s: %v", conf.RecordLocation, err)
		}
	}

	// Create data file
	var file *os.File
	var err error

	var writer *bufio.Writer
	hasHeader := false
	if conf.Append && fileExists(conf.RecordLocation+"/"+conf.DatafileName) {
		file, err = os.OpenFile(conf.RecordLocation+"/"+conf.DatafileName, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		writer = bufio.NewWriter(file)
		hasHeader = true // 文件已存在，假设头部已写入
	} else {
		file, err = os.Create(conf.RecordLocation + "/" + conf.DatafileName)
		writer = bufio.NewWriter(file)
		hasHeader = false
	}

	if err != nil {
		logger.Panicf("Error creating data file %s: %v", conf.DatafileName, err)
	}

	return &Recorder{
		recordLocation: conf.RecordLocation,
		datafileName:   conf.DatafileName,
		logger:         logger,
		mu:             &sync.Mutex{},
		writer:         writer,
		hasHeader:      hasHeader,
		showTypes:      conf.ShowTypes,
	}
}

func fileExists(filename string) bool {
	info, err := os.Stat(filename)
	if os.IsNotExist(err) {
		return false
	}
	return !info.IsDir()
}

func (r *Recorder) Record(result interface{}) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	v := reflect.ValueOf(result)
	if v.Kind() != reflect.Struct {
		return fmt.Errorf("result must be a struct")
	}

	if !r.hasHeader {
		t := v.Type()
		var header []string
		for i := 0; i < t.NumField(); i++ {
			if r.showTypes {
				header = append(header, fmt.Sprintf("%s(%s)", t.Field(i).Name, t.Field(i).Type))
			} else {
				header = append(header, t.Field(i).Name)
			}
		}
		r.writer.WriteString(strings.Join(header, ",") + "\n")
		r.hasHeader = true
	}

	var values []string
	for i := 0; i < v.NumField(); i++ {
		field := v.Field(i)
		values = append(values, formatValue(field))
	}
	r.writer.WriteString(strings.Join(values, ",") + "\n")
	r.writer.Flush()

	return nil
}

func formatValue(v reflect.Value) string {
	switch v.Type() {
	case reflect.TypeOf(time.Time{}):
		return fmt.Sprintf("%d", v.Interface().(time.Time).Unix())
	case reflect.TypeOf(time.Duration(0)):
		return fmt.Sprintf("%.2f", v.Interface().(time.Duration).Seconds())
	case reflect.TypeOf(int(0)):
		return fmt.Sprintf("%d", v.Interface().(int))
	case reflect.TypeOf(float64(0)):
		return fmt.Sprintf("%f", v.Interface().(float64))
	case reflect.TypeOf(bool(false)):
		return fmt.Sprintf("%t", v.Interface().(bool))
	default:
		return fmt.Sprintf("%v", v.Interface())
	}
}
