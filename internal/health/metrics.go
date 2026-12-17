package health

import "sync/atomic"

// Counts adalah salinan agregat counter kesehatan run (tanpa host, URL, atau program).
type Counts struct {
	TargetsTotal      int64 `json:"targets_total"`
	TargetsDone       int64 `json:"targets_done"`
	RequestsTotal     int64 `json:"requests_total"`
	RequestsOK        int64 `json:"requests_ok"`
	RequestsClientErr int64 `json:"requests_client_err"`
	Requests429       int64 `json:"requests_429"`
	Requests5xx       int64 `json:"requests_5xx"`
	RequestsTimeout   int64 `json:"requests_timeout"`
	RequestsError     int64 `json:"requests_error"`
	BlockedScope      int64 `json:"blocked_scope"`
	BlockedNetguard   int64 `json:"blocked_netguard"`
	BlockedRobots     int64 `json:"blocked_robots"`
	WAFChallenges     int64 `json:"waf_challenges"`
	EventsEmitted     int64 `json:"events_emitted"`
	EventsDropped     int64 `json:"events_dropped"`
	RetriesTotal      int64 `json:"retries_total"`
	BreakerTrips      int64 `json:"breaker_trips"`
}

func (c Counts) hasNegative() bool {
	return c.TargetsTotal < 0 ||
		c.TargetsDone < 0 ||
		c.RequestsTotal < 0 ||
		c.RequestsOK < 0 ||
		c.RequestsClientErr < 0 ||
		c.Requests429 < 0 ||
		c.Requests5xx < 0 ||
		c.RequestsTimeout < 0 ||
		c.RequestsError < 0 ||
		c.BlockedScope < 0 ||
		c.BlockedNetguard < 0 ||
		c.BlockedRobots < 0 ||
		c.WAFChallenges < 0 ||
		c.EventsEmitted < 0 ||
		c.EventsDropped < 0 ||
		c.RetriesTotal < 0 ||
		c.BreakerTrips < 0
}

// Metrics mengumpulkan counter agregat secara thread-safe berbasis atomic.
// Tidak ada field string agar mustahil membocorkan target atau identitas program.
type Metrics struct {
	targetsTotal      atomic.Int64
	targetsDone       atomic.Int64
	requestsTotal     atomic.Int64
	requestsOK        atomic.Int64
	requestsClientErr atomic.Int64
	requests429       atomic.Int64
	requests5xx       atomic.Int64
	requestsTimeout   atomic.Int64
	requestsError     atomic.Int64
	blockedScope      atomic.Int64
	blockedNetguard   atomic.Int64
	blockedRobots     atomic.Int64
	wafChallenges     atomic.Int64
	eventsEmitted     atomic.Int64
	eventsDropped     atomic.Int64
	retriesTotal      atomic.Int64
	breakerTrips      atomic.Int64
}

// NewMetrics mengembalikan instance Metrics baru yang siap dipakai lintas goroutine.
func NewMetrics() *Metrics {
	return &Metrics{}
}

func (m *Metrics) AddTargets(n int64) {
	if n > 0 {
		m.targetsTotal.Add(n)
	}
}
func (m *Metrics) IncTargetDone()     { m.targetsDone.Add(1) }
func (m *Metrics) IncRequest()        { m.requestsTotal.Add(1) }
func (m *Metrics) IncOK()             { m.requestsOK.Add(1) }
func (m *Metrics) IncClientErr()      { m.requestsClientErr.Add(1) }
func (m *Metrics) Inc429()            { m.requests429.Add(1) }
func (m *Metrics) Inc5xx()            { m.requests5xx.Add(1) }
func (m *Metrics) IncTimeout()        { m.requestsTimeout.Add(1) }
func (m *Metrics) IncError()          { m.requestsError.Add(1) }
func (m *Metrics) IncBlockedScope()   { m.blockedScope.Add(1) }
func (m *Metrics) IncBlockedNet()     { m.blockedNetguard.Add(1) }
func (m *Metrics) IncBlockedRobots()  { m.blockedRobots.Add(1) }
func (m *Metrics) IncWAFChallenge()   { m.wafChallenges.Add(1) }
func (m *Metrics) IncEventsEmitted()  { m.eventsEmitted.Add(1) }
func (m *Metrics) IncEventsDropped()  { m.eventsDropped.Add(1) }
func (m *Metrics) IncRetry()          { m.retriesTotal.Add(1) }
func (m *Metrics) IncBreakerTrip()    { m.breakerTrips.Add(1) }

// RecordHTTPStatus mencatat kategori kode status HTTP ke counter yang sesuai.
func (m *Metrics) RecordHTTPStatus(code int) {
	switch {
	case code == 429:
		m.Inc429()
	case code >= 200 && code < 400:
		m.IncOK()
	case code >= 400 && code < 500:
		m.IncClientErr()
	case code >= 500 && code <= 599:
		m.Inc5xx()
	default:
		m.IncError()
	}
}

// Snapshot mengambil potret nilai counter saat ini.
func (m *Metrics) Snapshot() Counts {
	return Counts{
		TargetsTotal:      m.targetsTotal.Load(),
		TargetsDone:       m.targetsDone.Load(),
		RequestsTotal:     m.requestsTotal.Load(),
		RequestsOK:        m.requestsOK.Load(),
		RequestsClientErr: m.requestsClientErr.Load(),
		Requests429:       m.requests429.Load(),
		Requests5xx:       m.requests5xx.Load(),
		RequestsTimeout:   m.requestsTimeout.Load(),
		RequestsError:     m.requestsError.Load(),
		BlockedScope:      m.blockedScope.Load(),
		BlockedNetguard:   m.blockedNetguard.Load(),
		BlockedRobots:     m.blockedRobots.Load(),
		WAFChallenges:     m.wafChallenges.Load(),
		EventsEmitted:     m.eventsEmitted.Load(),
		EventsDropped:     m.eventsDropped.Load(),
		RetriesTotal:      m.retriesTotal.Load(),
		BreakerTrips:      m.breakerTrips.Load(),
	}
}
