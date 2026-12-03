package ctlog

import (
	"reflect"
	"time"

	"filippo.io/sunlight/internal/tilelog"
	"github.com/prometheus/client_golang/prometheus"
)

type metrics struct {
	ReqCount    *prometheus.CounterVec
	ReqInFlight *prometheus.GaugeVec
	ReqDuration *prometheus.SummaryVec

	SeqNamesTileSize     prometheus.Summary
	SeqNamesTileGzipSize prometheus.Summary

	ConfigRoots prometheus.Gauge
	ConfigStart prometheus.Gauge
	ConfigEnd   prometheus.Gauge

	Issuers prometheus.Gauge

	AddChainCount *prometheus.CounterVec
	AddChainWait  prometheus.Summary

	CacheGetDuration        prometheus.Summary
	CachePutDuration        prometheus.Summary
	CachePutEntries         prometheus.Counter
	CachePutErrors          prometheus.Counter
	CacheDatabaseBytes      prometheus.Gauge
	CacheCheckpointDuration prometheus.Summary
	CacheCheckpointBusy     prometheus.Counter
	CacheCheckpointErrors   prometheus.Counter
	CacheWALFrames          prometheus.Gauge
}

func initMetrics() metrics {
	return metrics{
		ReqInFlight: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "http_in_flight_requests",
				Help: "Requests currently being served, by endpoint.",
			},
			[]string{"endpoint"},
		),
		ReqCount: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "http_requests_total",
				Help: "HTTP requests served, by endpoint and response code.",
			},
			[]string{"endpoint", "code"},
		),
		ReqDuration: prometheus.NewSummaryVec(
			prometheus.SummaryOpts{
				Name:       "http_request_duration_seconds",
				Help:       "HTTP request serving latencies in seconds, by endpoint.",
				Objectives: map[float64]float64{0.5: 0.05, 0.75: 0.025, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
			[]string{"endpoint"},
		),

		SeqNamesTileSize: prometheus.NewSummary(
			prometheus.SummaryOpts{
				Name:       "sequencing_names_tiles_bytes",
				Help:       "Uncompressed size of uploaded names tiles, including partials.",
				Objectives: map[float64]float64{0.5: 0.05, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
		),
		SeqNamesTileGzipSize: prometheus.NewSummary(
			prometheus.SummaryOpts{
				Name:       "sequencing_names_tiles_gzip_bytes",
				Help:       "Compressed size of uploaded names tiles, including partials.",
				Objectives: map[float64]float64{0.5: 0.05, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
		),

		ConfigRoots: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "config_roots_total",
				Help: "Number of accepted roots.",
			},
		),
		ConfigStart: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "config_notafter_start_timestamp_seconds",
				Help: "Start of the NotAfter accepted period.",
			},
		),
		ConfigEnd: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "config_notafter_end_timestamp_seconds",
				Help: "End of the NotAfter accepted period.",
			},
		),

		Issuers: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "issuers_cache_total",
				Help: "Number of issuers observed since restarting.",
			},
		),

		AddChainCount: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "addchain_requests_total",
				Help: "Number of add-[pre-]chain requests, by chain characteristics and errors if any.",
			},
			[]string{"error", "issuer", "root", "precert", "chain_len", "low_priority", "source", "reused"},
		),
		AddChainWait: prometheus.NewSummary(
			prometheus.SummaryOpts{
				Name:       "addchain_wait_seconds",
				Help:       "Duration of add-[pre-]chain pauses waiting for a leaf to be sequenced, excluding deduplicated entries.",
				Objectives: map[float64]float64{0.5: 0.05, 0.75: 0.025, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
		),

		CacheGetDuration: prometheus.NewSummary(
			prometheus.SummaryOpts{
				Name:       "cache_get_duration_seconds",
				Help:       "Duration of individual deduplication cache lookups.",
				Objectives: map[float64]float64{0.5: 0.05, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
		),
		CachePutDuration: prometheus.NewSummary(
			prometheus.SummaryOpts{
				Name:       "cache_put_duration_seconds",
				Help:       "Duration of batch deduplication cache inserts.",
				Objectives: map[float64]float64{0.5: 0.05, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
		),
		CachePutEntries: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "cache_put_entries_total",
				Help: "Number of entries in deduplication cache inserts, successful or not.",
			},
		),
		CachePutErrors: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "cache_put_errors_total",
				Help: "Number of failed deduplication cache inserts.",
			},
		),
		CacheDatabaseBytes: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "cache_database_bytes",
				Help: "Size of the deduplication cache database file.",
			},
		),
		CacheCheckpointDuration: prometheus.NewSummary(
			prometheus.SummaryOpts{
				Name:       "cache_checkpoint_duration_seconds",
				Help:       "Duration of deduplication cache WAL checkpoints.",
				Objectives: map[float64]float64{0.5: 0.05, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
		),
		CacheCheckpointBusy: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "cache_checkpoint_busy_total",
				Help: "Number of cache WAL checkpoints that couldn't complete and reset the WAL.",
			},
		),
		CacheCheckpointErrors: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "cache_checkpoint_errors_total",
				Help: "Number of failed cache WAL checkpoints.",
			},
		),
		CacheWALFrames: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "cache_wal_frames",
				Help: "Frames in the cache WAL as of the latest checkpoint.",
			},
		),
	}
}

func (l *Log) Metrics() []prometheus.Collector {
	var collectors []prometheus.Collector
	for i := 0; i < reflect.ValueOf(l.m).NumField(); i++ {
		collectors = append(collectors, reflect.ValueOf(l.m).Field(i).Interface().(prometheus.Collector))
	}
	return append(collectors, l.tree.Metrics()...)
}

// fmtErrorf returns an error like fmt.Errorf, but with a category derived from
// the format suitable for a metrics label.
func fmtErrorf(format string, args ...interface{}) error {
	return tilelog.Errorf(format, args...)
}

func errorCategory(err error) string {
	return tilelog.ErrorCategory(err)
}
