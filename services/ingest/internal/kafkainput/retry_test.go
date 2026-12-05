package kafkainput

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/beenuar/aisoc/services/ingest/internal/inbox"
	"github.com/beenuar/aisoc/services/ingest/internal/normalizer"
	kafka "github.com/segmentio/kafka-go"
)

// Fetch advances independently of CommitMessages, as kafka.Reader does.
// Reaching idle tells the test the entire input sequence has been processed.
type retryReader struct {
	*scriptedReader
	idle chan struct{}
	once sync.Once
}

func (r *retryReader) FetchMessage(ctx context.Context) (kafka.Message, error) {
	r.mu.Lock()
	exhausted := r.idx >= len(r.msgs)
	r.mu.Unlock()
	if exhausted {
		r.once.Do(func() { close(r.idle) })
		<-ctx.Done()
		return kafka.Message{}, ctx.Err()
	}
	return r.scriptedReader.FetchMessage(ctx)
}

type retryPublisher struct {
	failures  int
	attempts  []string
	delivered []string
	failed    chan struct{}
}

func (p *retryPublisher) PublishBatch(_ context.Context, events []*normalizer.NormalizedEvent) error {
	message := events[0].OcsfEvent["message"].(string)
	p.attempts = append(p.attempts, message)
	if p.failures > 0 {
		p.failures--
		if p.failed != nil {
			close(p.failed)
			p.failed = nil
		}
		return errors.New("downstream broker unavailable")
	}
	p.delivered = append(p.delivered, message)
	return nil
}

func retryRecords(poisonNext bool) []kafka.Message {
	next := []byte(`{"message":"second"}`)
	if poisonNext {
		next = nil
	}
	return []kafka.Message{
		{Topic: "customer.security", Partition: 3, Offset: 41, Value: []byte(`{"message":"first"}`)},
		{Topic: "customer.security", Partition: 3, Offset: 42, Value: next},
	}
}

func drainRetrySource(t *testing.T, s *Source, rd *retryReader) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	s.Start(ctx)
	select {
	case <-rd.idle:
	case <-ctx.Done():
		t.Error("source did not finish the input sequence")
	}
	cancel()
	s.Stop()
}

func TestTransientPublishFailureRetriesBeforeFetchingNext(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failures   int
		poisonNext bool
	}{
		{name: "success control"},
		{name: "one publish failure", failures: 1},
		{name: "repeated publish failures", failures: 2},
		{name: "poison after publish failure", failures: 1, poisonNext: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, scripted, _, _ := testHarness(t, retryRecords(tc.poisonNext), nil)
			rd := &retryReader{scriptedReader: scripted, idle: make(chan struct{})}
			pub := &retryPublisher{failures: tc.failures}
			s.reader, s.pub = rd, pub
			drainRetrySource(t, s, rd)

			wantAttempts := make([]string, tc.failures+1)
			for i := range wantAttempts {
				wantAttempts[i] = "first"
			}
			wantDelivered := []string{"first"}
			if !tc.poisonNext {
				wantAttempts = append(wantAttempts, "second")
				wantDelivered = append(wantDelivered, "second")
			}
			if !reflect.DeepEqual(pub.attempts, wantAttempts) {
				t.Errorf("publish attempts = %v, want %v: FetchMessage must not advance past a failed record", pub.attempts, wantAttempts)
			}
			if !reflect.DeepEqual(pub.delivered, wantDelivered) {
				t.Errorf("delivered = %v, want %v", pub.delivered, wantDelivered)
			}
			var offsets []int64
			for _, msg := range rd.committed {
				offsets = append(offsets, msg.Offset)
			}
			if !reflect.DeepEqual(offsets, []int64{41, 42}) {
				t.Errorf("committed offsets = %v, want [41 42]: committing 42 also acknowledges 41 in this partition", offsets)
			}
		})
	}
}

type retryTokens struct {
	*fakeTokens
	failures int
}

func (r *retryTokens) Resolve(ctx context.Context, token string) (*inbox.Token, error) {
	if r.failures > 0 {
		r.failures--
		return nil, errors.New("token database temporarily unavailable")
	}
	return r.fakeTokens.Resolve(ctx, token)
}

func TestTransientTokenFailureRetriesBeforeFetchingNext(t *testing.T) {
	s, scripted, _, tokens := testHarness(t, retryRecords(false), nil)
	rd := &retryReader{scriptedReader: scripted, idle: make(chan struct{})}
	pub := &retryPublisher{}
	s.reader, s.pub = rd, pub
	s.tokens = &retryTokens{fakeTokens: tokens, failures: 1}
	drainRetrySource(t, s, rd)
	if !reflect.DeepEqual(pub.delivered, []string{"first", "second"}) {
		t.Fatalf("delivered = %v, want [first second]: token lookup failure must not skip the record", pub.delivered)
	}
}

func TestCancellationDuringHandlingBackoffDoesNotFetchOrCommitNext(t *testing.T) {
	s, scripted, _, _ := testHarness(t, retryRecords(false), nil)
	failed := make(chan struct{})
	pub := &retryPublisher{failures: 100, failed: failed}
	s.pub = pub
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	s.Start(ctx)
	select {
	case <-failed:
	case <-ctx.Done():
		t.Error("publish failure was not reached")
	}
	cancel()
	s.Stop()
	if scripted.idx != 1 || scripted.commitCount() != 0 {
		t.Fatalf("after cancellation: fetched %d records, committed %d; want 1 and 0", scripted.idx, scripted.commitCount())
	}
	if s.Health().PermanentFailure {
		t.Fatal("cancellation was reported as a permanent source failure")
	}
}

type blockedRetryPublisher struct {
	attempts []string
	retrying chan struct{}
}

func (p *blockedRetryPublisher) PublishBatch(ctx context.Context, events []*normalizer.NormalizedEvent) error {
	p.attempts = append(p.attempts, events[0].OcsfEvent["message"].(string))
	if len(p.attempts) == 1 {
		return errors.New("downstream broker unavailable")
	}
	close(p.retrying)
	<-ctx.Done()
	return ctx.Err()
}

func TestAnInFlightRetryHoldsTheFetchPosition(t *testing.T) {
	s, rd, _, _ := testHarness(t, retryRecords(false), nil)
	pub := &blockedRetryPublisher{retrying: make(chan struct{})}
	s.pub = pub
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	s.Start(ctx)
	select {
	case <-pub.retrying:
	case <-ctx.Done():
		t.Error("second publish attempt was not reached")
	}
	// The publisher cannot finish this attempt until cancellation. Inspect
	// the fetch position while the retry is deliberately held in flight.
	rd.mu.Lock()
	fetched := rd.idx
	rd.mu.Unlock()
	cancel()
	s.Stop()
	if fetched != 1 || rd.commitCount() != 0 || !reflect.DeepEqual(pub.attempts, []string{"first", "first"}) {
		t.Fatalf("held retry: fetched=%d committed=%d attempts=%v; want 1, 0, [first first]", fetched, rd.commitCount(), pub.attempts)
	}
}

func TestStopDuringHandlingBackoffDoesNotFetchOrCommitNext(t *testing.T) {
	s, rd, _, _ := testHarness(t, retryRecords(false), nil)
	failed := make(chan struct{})
	s.pub = &retryPublisher{failures: 100, failed: failed}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.Start(ctx)
	select {
	case <-failed:
	case <-ctx.Done():
		t.Error("publish failure was not reached")
	}
	s.Stop()
	if rd.idx != 1 || rd.commitCount() != 0 {
		t.Fatalf("after Stop: fetched %d records, committed %d; want 1 and 0", rd.idx, rd.commitCount())
	}
}
