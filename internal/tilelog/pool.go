package tilelog

import (
	"context"
	mathrand "math/rand/v2"
	"sync"
	"testing"
	"time"
)

// Pools are the pools of entries of a log: the current one, which collects
// entries until it's time to sequence them, and the ones before it.
type Pools[E any] struct {
	// gate is acquired by Enter before mu, while the sequencer takes mu
	// directly, so that sequencing doesn't have to queue behind multiple Enter
	// calls under load. It's a one-slot channel so that it can be selected
	// with a context and a timeout.
	gate chan struct{}
	// mu is held between Enter and leave, and by the sequencer while rotating
	// current. This guarantees that an entry will never be added to a pool
	// that already started sequencing.
	mu      sync.Mutex
	current *Pool[E]
}

func NewPools[E any]() *Pools[E] {
	return &Pools[E]{gate: make(chan struct{}, 1), current: newPool[E]()}
}

// A Pool is a set of entries that are sequenced together.
type Pool[E any] struct {
	entries     []E
	lowPriority map[int]func() // entries idx => cancel func

	// done is closed when the pool has been sequenced and
	// the results below are ready.
	done chan struct{}

	err error
	// first is the 0-based index of entries[0] in the tree, and every
	// following entry is sequenced contiguously.
	first int64
	// timestamp is the timestamp of the checkpoint the entries are in.
	timestamp int64
}

func newPool[E any]() *Pool[E] {
	return &Pool[E]{
		done:        make(chan struct{}),
		lowPriority: make(map[int]func()),
	}
}

var ErrPoolFull = Errorf("the pool is full, try again later")

// poolGateLowPriorityTimeout and poolGateHighPriorityTimeout are how long an
// entry waits for the gate.
//
// Admission throughput is bounded by what happens between Enter and leave, so
// if that gets slow, an unbounded queue would grow until every request
// outlasts its client's timeout.
const (
	poolGateLowPriorityTimeout  = 100 * time.Millisecond
	poolGateHighPriorityTimeout = 1 * time.Second
)

var ErrTimeout = Errorf("timed out waiting for admission to the pool, try again later")

var ErrEvicted = Errorf("evicted to make way for higher priority leaves, try again later")

// Enter waits for admission to the current pool and returns it. Until leave
// is called, the pool will not start sequencing, and no other Enter returns.
//
// The error is ErrTimeout if the wait was too long.
func (ps *Pools[E]) Enter(ctx context.Context, lowPriority bool) (p *Pool[E], leave func(), err error) {
	timeout := poolGateHighPriorityTimeout
	if lowPriority {
		timeout = poolGateLowPriorityTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ps.gate <- struct{}{}:
	case <-timer.C:
		return nil, nil, ErrTimeout
	case <-ctx.Done():
		return nil, nil, Errorf("context canceled while queued for the pool: %w", ctx.Err())
	}
	ps.mu.Lock()
	leave = func() {
		ps.mu.Unlock()
		<-ps.gate
	}
	if err := ctx.Err(); err != nil {
		leave()
		return nil, nil, Errorf("context canceled while queued for the pool: %w", err)
	}
	return ps.current, leave, nil
}

// Lock stops entries from entering the current pool until Unlock. It is for
// the sequencer, and unlike Enter it doesn't queue.
func (ps *Pools[E]) Lock() { ps.mu.Lock() }

func (ps *Pools[E]) Unlock() { ps.mu.Unlock() }

// Rotate returns the current pool, to be sequenced, and replaces it with a
// new one. It must be called between Lock and Unlock.
func (ps *Pools[E]) Rotate() *Pool[E] {
	p := ps.current
	ps.current = newPool[E]()
	return p
}

// Run calls sequence every period, until it returns an error or ctx is done.
// Then, pending and future entries fail with the error Run returns.
func (ps *Pools[E]) Run(ctx context.Context, period time.Duration, sequence func(ctx context.Context) error) (err error) {
	// If the sequencer stops, return errors for all pending and future leaves.
	defer func() {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		ps.current.err = err
		close(ps.current.done)
	}()

	// Randomly stagger the sequencers to avoid conflicting for resources.
	if !testing.Testing() {
		time.Sleep(time.Duration(mathrand.Int64N(int64(period))))
	}

	t := time.NewTicker(period)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if err := sequence(ctx); err != nil {
				return err
			}
		}
	}
}

// Err returns the error the sequencer stopped with, if it did, in which case
// the pool will never be sequenced.
func (p *Pool[E]) Err() error { return p.err }

// Entries returns the entries of the pool, in the order they are to be
// sequenced. It is for the sequencer.
func (p *Pool[E]) Entries() []E { return p.entries }

// Full reports whether there is no space for an entry in the pool, if size is
// not zero and it is the maximum number of entries in a pool.
//
// Low priority entries might get evicted to make space for high priority ones.
func (p *Pool[E]) Full(size int, lowPriority bool) bool {
	return size > 0 && len(p.entries) >= size && (lowPriority || len(p.lowPriority) == 0)
}

// A Wait function waits until the pool of an entry is sequenced, and returns
// the index of the entry and the timestamp of the pool.
type Wait func(ctx context.Context) (index, timestamp int64, err error)

// Add adds an entry to the pool, between Enter and leave.
//
// If the entry is evicted to make space for a high priority one, its Wait
// function immediately returns ErrEvicted. If the pool is Full, it returns
// ErrPoolFull.
func (p *Pool[E]) Add(e E, size int, lowPriority bool) Wait {
	if p.Full(size, lowPriority) {
		return func(ctx context.Context) (int64, int64, error) {
			return 0, 0, ErrPoolFull
		}
	}
	n := len(p.entries)
	if size > 0 && n >= size {
		// This entry is high priority and there are low priority ones, so
		// evict one to make space for this entry.
		for nn, cancel := range p.lowPriority {
			cancel()
			delete(p.lowPriority, nn)
			n = nn
			p.entries[n] = e
			break
		}
	} else {
		p.entries = append(p.entries, e)
	}
	var cancelChan chan struct{}
	if lowPriority {
		cancelChan = make(chan struct{})
		p.lowPriority[n] = func() {
			close(cancelChan)
		}
	}
	return func(ctx context.Context) (int64, int64, error) {
		select {
		case <-ctx.Done():
			return 0, 0, Errorf("context canceled while waiting for sequencing: %w", ctx.Err())
		case <-cancelChan:
			return 0, 0, ErrEvicted
		case <-p.done:
			if err := ctx.Err(); err != nil {
				return 0, 0, Errorf("context canceled while waiting for sequencing: %w", err)
			}
			select {
			case <-cancelChan:
				return 0, 0, ErrEvicted
			default:
			}
			if p.err != nil {
				return 0, 0, p.err
			}
			if p.timestamp == 0 {
				panic("internal error: pool is ready but result is missing")
			}
			return p.first + int64(n), p.timestamp, nil
		}
	}
}

// Done delivers the outcome of sequencing the pool to the Wait functions of
// its entries: the index of the first one and the timestamp, or an error.
func (p *Pool[E]) Done(first, timestamp int64, err error) {
	p.first, p.timestamp, p.err = first, timestamp, err
	close(p.done)
}
