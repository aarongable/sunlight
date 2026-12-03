package tilelog

import (
	"reflect"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type metrics struct {
	SeqCount            *prometheus.CounterVec
	SeqPoolSize         prometheus.Summary
	SeqDuration         prometheus.Summary
	SeqPhaseDuration    *prometheus.SummaryVec
	SeqLeafSize         prometheus.Summary
	SeqTiles            prometheus.Counter
	SeqDataTileSize     prometheus.Summary
	SeqDataTileGzipSize prometheus.Summary

	TreeTime prometheus.Gauge
	TreeSize prometheus.Gauge

	StagingDiscardErrors prometheus.Counter
}

func initMetrics() metrics {
	return metrics{
		SeqCount: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "sequencing_rounds_total",
				Help: "Number of sequencing rounds, by error category if failed.",
			},
			[]string{"error"},
		),
		SeqPoolSize: prometheus.NewSummary(
			prometheus.SummaryOpts{
				Name:       "sequencing_pool_entries",
				Help:       "Number of entries in the pools being sequenced.",
				Objectives: map[float64]float64{0.5: 0.05, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
		),
		SeqDuration: prometheus.NewSummary(
			prometheus.SummaryOpts{
				Name:       "sequencing_duration_seconds",
				Help:       "Duration of sequencing rounds, successful or not.",
				Objectives: map[float64]float64{0.5: 0.05, 0.75: 0.025, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
		),
		SeqPhaseDuration: prometheus.NewSummaryVec(
			prometheus.SummaryOpts{
				Name:       "sequencing_phase_duration_seconds",
				Help:       "Duration of sequencing round phases, up to the point of failure.",
				Objectives: map[float64]float64{0.5: 0.05, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
			[]string{"phase"},
		),
		SeqLeafSize: prometheus.NewSummary(
			prometheus.SummaryOpts{
				Name:       "sequencing_leaf_bytes",
				Help:       "Size of leaves in sequencing rounds, successful or not.",
				Objectives: map[float64]float64{0.5: 0.05, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
		),
		SeqTiles: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "sequencing_uploaded_tiles_total",
				Help: "Number of tiles uploaded in successful rounds, including partials.",
			},
		),
		SeqDataTileSize: prometheus.NewSummary(
			prometheus.SummaryOpts{
				Name:       "sequencing_data_tiles_bytes",
				Help:       "Uncompressed size of uploaded data tiles, including partials.",
				Objectives: map[float64]float64{0.5: 0.05, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
		),
		SeqDataTileGzipSize: prometheus.NewSummary(
			prometheus.SummaryOpts{
				Name:       "sequencing_data_tiles_gzip_bytes",
				Help:       "Compressed size of uploaded data tiles, including partials.",
				Objectives: map[float64]float64{0.5: 0.05, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
		),

		TreeTime: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "tree_timestamp_seconds",
				Help: "Timestamp of the latest published tree head.",
			},
		),
		TreeSize: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "tree_size_leaves_total",
				Help: "Size of the latest published tree head.",
			},
		),

		StagingDiscardErrors: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "staging_discard_errors_total",
				Help: "Number of errors discarding staging entries.",
			},
		),
	}
}

// Metrics returns the metrics of the tree and of its Backend.
func (t *Tree) Metrics() []prometheus.Collector {
	var collectors []prometheus.Collector
	for i := 0; i < reflect.ValueOf(t.m).NumField(); i++ {
		collectors = append(collectors, reflect.ValueOf(t.m).Field(i).Interface().(prometheus.Collector))
	}
	return append(collectors, t.c.Backend.Metrics()...)
}
