// Command rearwindow runs a Post-Quantum Opt-Out Certificate authority.
//
// Allowlisted submitters send it precertificates over the RFC 6962
// add-pre-chain endpoint. It sequences a certificate for each in a
// c2sp.org/mtc-tlog issuance log, gets the new entries cosigned by a
// c2sp.org/tlog-mirror, and returns the certificate in the encoding of the
// Embedded Alternate Issuer Certificates Internet-Draft, in place of an SCT.
//
// A YAML config file is required (specified with -c, by default
// rearwindow.yaml), the keys are documented in the [Config] type.
//
// If the command line flag -testcert is passed, ACME will be disabled and the
// certificate will be loaded from rearwindow.pem and rearwindow-key.pem.
//
// Metrics are exposed publicly at /metrics, and logs are written to stderr in
// human-readable format, and to stdout in JSON format.
package main

import (
	"cmp"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"filippo.io/sunlight/internal/ccadb"
	"filippo.io/sunlight/internal/cosign"
	"filippo.io/sunlight/internal/ctlog"
	"filippo.io/sunlight/internal/mtclog"
	"filippo.io/sunlight/internal/pqooc"
	"filippo.io/sunlight/internal/stdlog"
	"filippo.io/sunlight/internal/tilelog"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/sync/errgroup"
	"gopkg.in/yaml.v3"
)

type Config struct {
	// Name is the display name for this instance, used as the HTML page
	// title. Optional. If empty, the title defaults to "rearwindow".
	Name string

	// Listen are the addresses to listen on, e.g. ":443".
	Listen []string

	// ACME configures how rearwindow automatically obtains certificates for its
	// HTTPS endpoints. It works like in Sunlight, but it is not optional,
	// because submitters are authenticated over TLS.
	ACME struct {
		// Cache is the path to the directory where keys and certificates will
		// be stored. It will be created if it doesn't already exist.
		Cache string

		// Hosts are extra names for which rearwindow will obtain a certificate,
		// beyond those configured as part of the SubmissionPrefix of logs.
		// Optional.
		Hosts []string

		// Directory is an ACME directory URL to request a certificate from.
		// Defaults to Let's Encrypt Production. Optional.
		Directory string
	}

	// Checkpoints, ETagS3, or DynamoDB configure the global lock backend, which
	// stores the latest checkpoint for each log, with compare-and-swap
	// semantics. Only one of these can be set at the same time. They work like
	// in Sunlight.

	// Checkpoints is the path to the SQLite file.
	//
	// The database must already exist to protect against accidental
	// misconfiguration. Create the table with:
	//
	//     $ sqlite3 checkpoints.db "CREATE TABLE checkpoints (logID BLOB PRIMARY KEY, body BLOB NOT NULL) STRICT"
	//
	Checkpoints string

	// ETagS3 is an S3-compatible object storage bucket that supports ETag on
	// both reads and writes, and If-Match on writes, such as Tigris.
	ETagS3 struct {
		Region   string
		Bucket   string
		Endpoint string
	}

	DynamoDB struct {
		Region string

		// Table is the name of the DynamoDB table.
		//
		// The table must have a primary key named "logID" of type binary.
		Table string

		// Endpoint is the base URL the AWS SDK will use to connect to DynamoDB. Optional.
		Endpoint string
	}

	// Cosigners is the HTTPS URL prefix or the directory of the cosigners.json
	// and cosigners.pem files that list the mirrors of the logs. Optional. It
	// defaults to the list of the Chrome Quantum-resistant Root Store.
	//
	// The CA of each log must be one of the issuers in the list. The mirrors
	// in the same realm as the CA get all its entries, and the first of those
	// that are Usable to answer cosigns each certificate. The list is
	// refreshed every 15 minutes and on SIGHUP.
	Cosigners string

	// BlockedSPKIs is a list of hex-encoded SHA-256 hashes of
	// SubjectPublicKeyInfo values. Submissions to any log that chain through a
	// certificate with one of these keys, including the root, are rejected.
	// Optional.
	BlockedSPKIs []string

	Logs []LogConfig
}

type LogConfig struct {
	// CAID is the trust anchor ID of the CA, as the arcs of its OID under
	// 1.3.6.1.4.1, e.g. "32473.1". It is the issuer of the certificates.
	CAID string

	// LogNumber is the number of the log among the logs of the CA, from 1 to
	// 65535. With the index of the entry, it makes the serial number of a
	// certificate.
	//
	// The origin of the log is oid/1.3.6.1.4.1.<CAID>.0.<LogNumber>.
	LogNumber uint16

	// ShortName is the short name for the log, used as a metrics and logs label.
	ShortName string

	// Inception is the creation date of the log, as an RFC 3339 date.
	//
	// On the inception date, the log will be created if it doesn't exist. After
	// that date, a non-existing log will be a fatal error. This assumes it is
	// due to misconfiguration, and prevents accidental forks.
	Inception string

	// Period is the time between sequence operations, as milliseconds.
	//
	// Submissions are answered once the pool they are in is sequenced and
	// cosigned by a mirror. If that is still in progress when the next one is
	// due, the next one will be skipped.
	//
	// Defaults to 1000 milliseconds (1 second).
	Period int

	// SubmissionPrefix is the full URL of the submission prefix of the log,
	// under which the HTTP server will serve ct/v1/add-pre-chain and
	// ct/v1/get-roots. rearwindow will obtain a certificate for the host of
	// this URL.
	SubmissionPrefix string

	// MonitoringPrefix is the full URL of the c2sp.org/tlog-tiles prefix of
	// the log, which serves the S3 bucket or the local directory, for example
	// with Skylight. The HTTP server does not serve it.
	MonitoringPrefix string

	// Submitters is the path to a PEM file of the TLS client certificates
	// that can submit to the log. It is reloaded with the roots.
	//
	// A submitter must present one of these certificates, which must have an
	// ML-DSA key and be within its validity period, over TLS 1.3 with a
	// post-quantum key exchange. Only the certificate itself is checked, not
	// who issued it.
	Submitters string

	// Roots is the path to the accepted roots as a PEM file. Optional. Only
	// one of CCADBRoots and Roots can be set.
	Roots string

	// CCADBRoots can be "trusted" or "testing". Optional. It defaults to
	// "trusted" if Roots is not set. It works like in Sunlight, except for
	// the Merge Delay Monitor Root.
	//
	// The roots are refreshed every 15 minutes and on SIGHUP, but roots are
	// never removed for the lifespan of a log.
	CCADBRoots string

	// ExtraRoots is the path to a PEM file containing extra roots that are
	// merged with those fetched from CCADB. Optional.
	ExtraRoots string

	// Secret is the path to a file containing a secret seed from which the
	// private key of the CA is derived. It must be exactly 32 bytes long.
	//
	// The logs of a CA share its key, so they have the same Secret. To
	// generate a new seed or display the ML-DSA-44 public key, run:
	//
	//   $ sunlight-keygen -f seed.bin -witness oid/1.3.6.1.4.1.<CAID>
	//
	Secret string

	// PoolSize is the maximum number of submissions pending in the sequencing
	// pool. Since the pool is sequenced every Period, it works as a qps limit.
	// If the pool is full, submissions are rejected with a 503. Zero means no
	// limit.
	PoolSize int

	// S3Region is the AWS region for the S3 bucket.
	S3Region string

	// S3Bucket is the name of the S3 bucket. The S3Bucket + S3KeyPrefix
	// combination must be dedicated to this log instance.
	//
	// Only one of S3Bucket or LocalDirectory can be set at the same time.
	S3Bucket string

	// S3Endpoint is the base URL the AWS SDK will use to connect to S3. Optional.
	S3Endpoint string

	// S3KeyPrefix is a prefix on all keys written to S3. Optional.
	S3KeyPrefix string

	// LocalDirectory is the path to a local directory where the log will store
	// its data. It must be dedicated to this specific log instance. It will
	// be created if it doesn't already exist.
	LocalDirectory string
}

// logInfo is used on the homepage.
type logInfo struct {
	Name             string
	ShortName        string
	CA               string
	LogNumber        uint16
	SubmissionPrefix string // with trailing slash
	MonitoringPrefix string // with trailing slash
	RateLimit        int
	VerifierKey      string
	PublicKeyPEM     string
	PublicKeyBase64  string
	KeyID            string

	mirrors    atomic.Pointer[[]cosign.Mirror]
	submitters atomic.Pointer[[]*x509.Certificate]
}

func (li *logInfo) Mirrors() []cosign.Mirror {
	if mirrors := li.mirrors.Load(); mirrors != nil {
		return *mirrors
	}
	return nil
}

func (li *logInfo) Submitters() []*x509.Certificate {
	if submitters := li.submitters.Load(); submitters != nil {
		return *submitters
	}
	return nil
}

//go:embed home.html
var homeHTML string
var homeTmpl = template.Must(template.New("home").Funcs(template.FuncMap{
	"fingerprint": func(c *x509.Certificate) string { return fmt.Sprintf("%x", sha256.Sum256(c.Raw)) },
}).Parse(homeHTML))

func main() {
	fs := flag.NewFlagSet("rearwindow", flag.ExitOnError)
	configFlag := fs.String("c", "rearwindow.yaml", "path to the config file")
	testCertFlag := fs.Bool("testcert", false, "use rearwindow.pem and rearwindow-key.pem instead of ACME")
	fs.Parse(os.Args[1:])

	logger := slog.New(stdlog.Handler)

	yml, err := os.ReadFile(*configFlag)
	if err != nil {
		fatalError(logger, "failed to read config file", "err", err)
	}
	c := &Config{}
	if err := yaml.Unmarshal(yml, c); err != nil {
		fatalError(logger, "failed to parse config file", "err", err)
	}
	if !*testCertFlag && c.ACME.Cache == "" {
		fatalError(logger, "ACME is not configured")
	}
	if len(c.Logs) == 0 {
		fatalError(logger, "no Logs specified in config")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	metrics := prometheus.NewRegistry()
	metrics.MustRegister(collectors.NewGoCollector())
	metrics.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	mux.Handle("/metrics", promhttp.HandlerFor(metrics, promhttp.HandlerOpts{
		ErrorLog: slog.NewLogLogger(stdlog.Handler.WithAttrs(
			[]slog.Attr{slog.String("source", "metrics")},
		), slog.LevelWarn),
	}))
	sunlightMetrics := prometheus.WrapRegistererWithPrefix("sunlight_", metrics)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveGroup, ctx := errgroup.WithContext(ctx)

	var db tilelog.LockBackend
	switch {
	case c.Checkpoints != "" && c.DynamoDB.Table != "" ||
		c.Checkpoints != "" && c.ETagS3.Bucket != "" ||
		c.DynamoDB.Table != "" && c.ETagS3.Bucket != "":
		fatalError(logger, "only one of Checkpoints, DynamoDB, or ETagS3 can be set at the same time")

	case c.Checkpoints != "":
		b, err := ctlog.NewSQLiteBackend(ctx, c.Checkpoints, logger)
		if err != nil {
			fatalError(logger, "failed to create SQLite checkpoint backend", "err", err)
		}
		sunlightMetrics.MustRegister(b.Metrics()...)
		db = b

	case c.DynamoDB.Table != "":
		b, err := ctlog.NewDynamoDBBackend(ctx,
			c.DynamoDB.Region, c.DynamoDB.Table, c.DynamoDB.Endpoint, logger)
		if err != nil {
			fatalError(logger, "failed to create DynamoDB backend", "err", err)
		}
		sunlightMetrics.MustRegister(b.Metrics()...)
		db = b

	case c.ETagS3.Bucket != "":
		b, err := ctlog.NewETagBackend(ctx,
			c.ETagS3.Region, c.ETagS3.Bucket, c.ETagS3.Endpoint, logger)
		if err != nil {
			fatalError(logger, "failed to create ETag S3 backend", "err", err)
		}
		sunlightMetrics.MustRegister(b.Metrics()...)
		db = b

	default:
		fatalError(logger, "neither Checkpoints nor DynamoDB are set, one must be used")
	}

	sequencerGroup, sequencerContext := errgroup.WithContext(ctx)

	var logs []*logInfo
	var acmeHosts []string
	homeHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if err := homeTmpl.Execute(w, struct {
			Title string
			Logs  []*logInfo
		}{
			Title: cmp.Or(c.Name, "rearwindow"),
			Logs:  logs,
		}); err != nil {
			logger.Error("failed to execute homepage template", "err", err)
		}
	})
	mux.Handle("/{$}", homeHandler)

	var blockedSPKIs [][32]byte
	for _, s := range c.BlockedSPKIs {
		h, err := hex.DecodeString(s)
		if err != nil || len(h) != sha256.Size {
			fatalError(logger, "BlockedSPKIs entries must be hex-encoded SHA-256 hashes", "entry", s)
		}
		blockedSPKIs = append(blockedSPKIs, [32]byte(h))
	}

	for _, lc := range c.Logs {
		if lc.ShortName == "" {
			fatalError(logger, "missing short name for log")
		}
		logger := slog.New(stdlog.Handler.WithAttrs([]slog.Attr{
			slog.String("log", lc.ShortName),
		}))
		ca, err := pqooc.ParseTrustAnchorID(lc.CAID)
		if err != nil {
			fatalError(logger, "failed to parse CAID", "err", err)
		}
		if lc.LogNumber == 0 {
			fatalError(logger, "LogNumber must be between 1 and 65535")
		}
		origin := ca.LogOrigin(lc.LogNumber)
		if slices.ContainsFunc(logs, func(li *logInfo) bool {
			return li.ShortName == lc.ShortName || li.Name == origin
		}) {
			fatalError(logger, "duplicate log")
		}

		var b tilelog.Backend
		switch {
		case lc.S3Bucket != "" && lc.LocalDirectory != "":
			fatalError(logger, "only one of S3Bucket or LocalDirectory can be set at the same time")
		case lc.S3Bucket != "":
			b, err = ctlog.NewS3Backend(ctx, lc.S3Region, lc.S3Bucket, lc.S3Endpoint, lc.S3KeyPrefix, logger)
			if err != nil {
				fatalError(logger, "failed to create backend", "err", err)
			}
		case lc.LocalDirectory != "":
			b, err = ctlog.NewLocalBackend(ctx, lc.LocalDirectory, logger)
			if err != nil {
				fatalError(logger, "failed to create backend", "err", err)
			}
		default:
			fatalError(logger, "neither S3Bucket nor LocalDirectory are set, one must be used")
		}

		seed, err := os.ReadFile(lc.Secret)
		if err != nil {
			fatalError(logger, "failed to load seed", "err", err)
		}
		if len(seed) != 32 {
			fatalError(logger, "seed file must be exactly 32 bytes")
		}
		// The CA is the cosigner of its logs, so its key is derived like the
		// key of a Sunlight witness with its name.
		mldsaSecret := make([]byte, mldsa.PrivateKeySize)
		if _, err := io.ReadFull(hkdf.New(sha256.New, seed, []byte("sunlight ML-DSA-44 witness key"),
			[]byte(ca.Name())), mldsaSecret); err != nil {
			fatalError(logger, "failed to derive ML-DSA-44 key", "err", err)
		}
		k, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), mldsaSecret)
		if err != nil {
			fatalError(logger, "failed to generate ML-DSA-44 key", "err", err)
		}

		lc.SubmissionPrefix = strings.TrimSuffix(lc.SubmissionPrefix, "/")
		lc.MonitoringPrefix = strings.TrimSuffix(lc.MonitoringPrefix, "/")
		prefix, err := url.Parse(lc.SubmissionPrefix)
		if err != nil {
			fatalError(logger, "failed to parse SubmissionPrefix", "err", err)
		}
		if prefix.Scheme != "https" {
			fatalError(logger, "SubmissionPrefix must be an https URL", "prefix", lc.SubmissionPrefix)
		}
		if prefix.Host == "" {
			fatalError(logger, "SubmissionPrefix must have a host", "prefix", lc.SubmissionPrefix)
		}
		acmeHosts = append(acmeHosts, prefix.Hostname())

		mirrors := cosign.NewMirrors(origin, logger)
		cc := &mtclog.Config{
			CA:           ca,
			LogNumber:    lc.LogNumber,
			Key:          k,
			Mirrors:      mirrors,
			PoolSize:     lc.PoolSize,
			Backend:      b,
			Lock:         db,
			Log:          logger,
			BlockedSPKIs: blockedSPKIs,
		}

		if time.Now().Format(time.DateOnly) == lc.Inception {
			logger.Info("today is the Inception date, creating log")
			if err := mtclog.CreateLog(ctx, cc); err == tilelog.ErrLogExists {
				logger.Info("log exists")
			} else if err != nil {
				fatalError(logger, "failed to create log", "err", err)
			}
		}

		l, err := mtclog.LoadLog(ctx, cc)
		if errors.Is(err, tilelog.ErrLogNotFound) {
			fatalError(logger, "log not found, but today is not the Inception date",
				"today", time.Now().Format(time.DateOnly), "inception", lc.Inception)
		} else if err != nil {
			fatalError(logger, "failed to load log", "err", err)
		}

		pkix, err := x509.MarshalPKIXPublicKey(k.Public())
		if err != nil {
			fatalError(logger, "failed to marshal public key", "err", err)
		}
		keyID := sha256.Sum256(pkix)
		li := &logInfo{
			Name:             origin,
			ShortName:        lc.ShortName,
			CA:               ca.String(),
			LogNumber:        lc.LogNumber,
			SubmissionPrefix: lc.SubmissionPrefix + "/",
			MonitoringPrefix: lc.MonitoringPrefix + "/",
			RateLimit:        lc.PoolSize * 1000 / cmp.Or(lc.Period, 1000),
			VerifierKey:      l.Signer().Verifier().String(),
			PublicKeyPEM:     string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix})),
			PublicKeyBase64:  base64.StdEncoding.EncodeToString(pkix),
			KeyID:            hex.EncodeToString(keyID[:]),
		}
		logs = append(logs, li)

		switch {
		case lc.Roots != "" && (lc.CCADBRoots != "" || lc.ExtraRoots != ""):
			fatalError(logger, "can't set both Roots and CCADBRoots or ExtraRoots")
		case lc.CCADBRoots != "" && lc.CCADBRoots != "trusted" && lc.CCADBRoots != "testing":
			fatalError(logger, "CCADBRoots must be 'trusted', 'testing', or empty",
				"CCADBRoots", lc.CCADBRoots)
		}
		// reload loads the submitters and the roots, and the mirrors from the
		// cosigner list.
		reload := func() (err error) {
			submitters, e := loadSubmitters(lc.Submitters)
			if e != nil {
				err = errors.Join(err, fmt.Errorf("failed to load Submitters: %w", e))
			} else {
				li.submitters.Store(&submitters)
			}
			if lc.Roots != "" {
				rootsPEM, e := os.ReadFile(lc.Roots)
				if e == nil {
					e = l.SetRootsFromPEM(ctx, rootsPEM)
				}
				if e != nil {
					err = errors.Join(err, fmt.Errorf("failed to load Roots: %w", e))
				}
			} else if _, e := ccadb.AddRoots(ctx, logger, l, lc.CCADBRoots == "testing", lc.ExtraRoots); e != nil {
				// Not fatal at startup, because the roots are stored with the log.
				logger.Error("failed to load CCADB roots", "err", e)
			}
			list, e := cosign.FetchMirrors(ctx, cmp.Or(c.Cosigners, cosign.ChromeCosigners), ca)
			if e == nil {
				e = mirrors.Set(list)
			}
			if e != nil {
				err = errors.Join(err, fmt.Errorf("failed to load mirrors: %w", e))
			} else {
				li.mirrors.Store(&list)
			}
			return err
		}
		if err := reload(); err != nil {
			fatalError(logger, "failed to load submitters, roots, and mirrors", "err", err)
		}
		reloadChan := make(chan os.Signal, 1)
		signal.Notify(reloadChan, syscall.SIGHUP)
		serveGroup.Go(func() error {
			ticker := time.NewTicker(15 * time.Minute)
			for {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-reloadChan:
				case <-ticker.C:
				}
				if err := reload(); err != nil {
					logger.Error("failed to reload submitters, roots, and mirrors", "err", err)
				}
			}
		})

		period := 1 * time.Second
		if lc.Period > 0 {
			period = time.Duration(lc.Period) * time.Millisecond
		}
		sequencerGroup.Go(func() error {
			return l.RunSequencer(sequencerContext, period)
		})

		handler := http.StripPrefix(prefix.Path, l.Handler())
		mux.HandleFunc(prefix.Hostname()+prefix.Path+"/ct/v1/", func(w http.ResponseWriter, r *http.Request) {
			// Only get-roots is open to everyone.
			if r.Method != http.MethodGet {
				if err := authenticateSubmitter(r.TLS, li.Submitters()); err != nil {
					logger.DebugContext(r.Context(), "unauthorized request", "err", err)
					http.Error(w, "unauthorized: "+err.Error(), http.StatusForbidden)
					return
				}
			}
			handler.ServeHTTP(w, r)
		})
		mux.Handle(prefix.Hostname()+prefix.Path+"/{$}", homeHandler)

		prometheus.WrapRegistererWith(prometheus.Labels{"log": lc.ShortName}, sunlightMetrics).
			MustRegister(l.Metrics()...)
	}

	s := &http.Server{
		Handler:     mux,
		ReadTimeout: 5 * time.Second,
		// A submission can wait for two sequencings of up to 15 seconds each.
		WriteTimeout: 40 * time.Second,
		ErrorLog:     stdlog.HTTPErrorLog,
	}
	if *testCertFlag {
		cert, err := tls.LoadX509KeyPair("rearwindow.pem", "rearwindow-key.pem")
		if err != nil {
			fatalError(logger, "failed to load test cert", "err", err)
		}
		s.TLSConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
		}
	} else {
		acmeHosts = append(acmeHosts, c.ACME.Hosts...)
		m := &autocert.Manager{
			Cache:      autocert.DirCache(c.ACME.Cache),
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(acmeHosts...),
			Client: &acme.Client{
				DirectoryURL: c.ACME.Directory,
				UserAgent:    "filippo.io/sunlight",
			},
		}
		s.TLSConfig = m.TLSConfig()
	}
	s.TLSConfig.MinVersion = tls.VersionTLS13
	// authenticateSubmitter rejects resumed connections.
	s.TLSConfig.SessionTicketsDisabled = true
	// Client certificates are checked against the Submitters of the log by
	// authenticateSubmitter.
	s.TLSConfig.ClientAuth = tls.RequestClientCert

	if len(c.Listen) == 0 {
		fatalError(logger, "no Listen addresses specified in config")
	}
	for _, addr := range c.Listen {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			fatalError(logger, "failed to listen", "addr", addr, "err", err)
		}
		serveGroup.Go(func() error {
			return s.ServeTLS(l, "", "")
		})
	}

	if err := sequencerGroup.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		logger.Error("sequencer error", "err", err)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.Shutdown(shutdownCtx); err != nil {
		logger.Error("Shutdown error", "err", err)
	}

	if err := serveGroup.Wait(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("serve error", "err", err)
	}

	os.Exit(1)
}

func loadSubmitters(path string) ([]*x509.Certificate, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var submitters []*x509.Certificate
	for {
		var block *pem.Block
		block, pemBytes = pem.Decode(pemBytes)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("PEM block is not a CERTIFICATE")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		if cert.PublicKeyAlgorithm != x509.MLDSA {
			return nil, errors.New("certificate key is not ML-DSA")
		}
		submitters = append(submitters, cert)
	}
	if len(submitters) == 0 {
		return nil, errors.New("no certificates")
	}
	return submitters, nil
}

// authenticateSubmitter checks that a request came over a connection that an
// attacker with a quantum computer could neither have made nor hijacked: TLS
// 1.3 with a post-quantum hybrid key exchange and one of the submitters as
// the client certificate, which has to have an ML-DSA key.
//
// The client certificate only has to be in submitters and within its validity
// period. Its chain is not verified.
func authenticateSubmitter(cs *tls.ConnectionState, submitters []*x509.Certificate) error {
	if cs == nil {
		return errors.New("not a TLS connection")
	}
	if cs.Version != tls.VersionTLS13 {
		return errors.New("not a TLS 1.3 connection")
	}
	// A resumed connection is only as good as the one it was resumed from,
	// which we know nothing about.
	if cs.DidResume {
		return errors.New("resumed TLS connection")
	}
	switch cs.CurveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
	default:
		return errors.New("key exchange is not post-quantum")
	}
	// The client only proves possession of the key of its first certificate.
	if len(cs.PeerCertificates) == 0 {
		return errors.New("missing client certificate")
	}
	leaf := cs.PeerCertificates[0]
	if leaf.PublicKeyAlgorithm != x509.MLDSA {
		return errors.New("client key is not ML-DSA")
	}
	if !slices.ContainsFunc(submitters, leaf.Equal) {
		return errors.New("unknown client certificate")
	}
	if now := time.Now(); now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return errors.New("client certificate is expired or not yet valid")
	}
	return nil
}

func fatalError(logger *slog.Logger, msg string, args ...any) {
	logger.Error(msg, args...)
	os.Exit(1)
}
