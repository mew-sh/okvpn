package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// ---- styles ----

var (
	tuiTitle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("212"))
	tuiKey    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	tuiDim    = lipgloss.NewStyle().Foreground(lipgloss.Color("241"))
	tuiOK     = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	tuiErr    = lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	tuiCursor = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("212"))
	tuiLabel  = lipgloss.NewStyle().Foreground(lipgloss.Color("250"))
)

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

const (
	listWindow   = 10
	logTailLines = 8
)

// ---- TUI state ----

type tuiState struct {
	mu        sync.Mutex
	up        *upstream
	cfgPath   string // config file to persist target/listen changes to ("" = no-op)
	listen    string // current listen addr
	provider  string // active provider name
	region    string // active region id
	premium   bool
	state     string // persisted tunnel state: running | stopped
	providers map[string]provider
	order     []string // provider names in display order
	ln        net.Listener
	server    *proxyServer
	listenErr string
	logLines  []string
	logFile   *os.File
}

type targetInfo struct{ provider, region string }

func (s *tuiState) activeTarget() targetInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return targetInfo{s.provider, s.region}
}

func (s *tuiState) providerNamed(name string) provider {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.providers[name]
}

func (s *tuiState) providerOrder() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.order...)
}

func (s *tuiState) currentListen() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listen
}

func (s *tuiState) isRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ln != nil
}

func (s *tuiState) isStopped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state == stateStopped
}

// dialer returns the custom-DNS dialer wired into the proxy server, or nil
// (system resolver) when the server is not up yet (tests).
func (s *tuiState) dialer() dialFunc {
	s.mu.Lock()
	srv := s.server
	s.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.dialHost
}

func (s *tuiState) logf(format string, args ...any) {
	line := time.Now().Format("15:04:05 ") + fmt.Sprintf(format, args...)
	s.mu.Lock()
	s.logLines = append(s.logLines, line)
	if len(s.logLines) > 500 {
		s.logLines = s.logLines[len(s.logLines)-500:]
	}
	f := s.logFile
	s.mu.Unlock()
	if f != nil {
		fmt.Fprintln(f, line)
	}
}

// tuiViewState is a snapshot of state read by View.
type tuiViewState struct {
	listen, provider, region string
	premium, listening       bool
	listenErr                string
	logs                     []string
}

func (s *tuiState) snapshot() tuiViewState {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := tuiViewState{
		listen: s.listen, provider: s.provider, region: s.region,
		premium: s.premium, listening: s.ln != nil, listenErr: s.listenErr,
	}
	if n := len(s.logLines); n > 0 {
		if n > logTailLines {
			n = logTailLines
		}
		v.logs = append([]string(nil), s.logLines[len(s.logLines)-n:]...)
	}
	return v
}

// ensureServerLocked returns the proxy server, creating it on first use.
// Caller must hold s.mu.
func (s *tuiState) ensureServerLocked() *proxyServer {
	if s.server == nil {
		s.server = &proxyServer{up: s.up}
		if s.up != nil {
			s.up.setDialer(s.server.dialHost)
		}
	}
	return s.server
}

// restartListener binds newAddr before closing the old listener, so a failed
// port change leaves the previous listener running.
func (s *tuiState) restartListener(newAddr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ln, err := net.Listen("tcp", newAddr)
	if err != nil {
		s.listenErr = err.Error()
		return err
	}
	old := s.ln
	s.ln = ln
	s.listen = newAddr
	s.listenErr = ""
	s.state = stateRunning
	srv := s.ensureServerLocked()
	srv.setListener(ln)
	go srv.acceptLoop(ln)
	if old != nil {
		old.Close()
	}
	return nil
}

// setListen updates the configured address without starting a stopped tunnel.
func (s *tuiState) setListen(addr string) error {
	s.mu.Lock()
	s.listen = addr
	s.listenErr = ""
	s.mu.Unlock()
	return nil
}

// startTunnel binds the configured listener and persists state=running.
func (s *tuiState) startTunnel() error {
	s.mu.Lock()
	if s.ln != nil {
		s.state = stateRunning
		s.mu.Unlock()
		return nil
	}
	addr := s.listen
	if addr == "" {
		addr = "127.0.0.1:10780"
		s.listen = addr
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.listenErr = err.Error()
		s.mu.Unlock()
		return err
	}
	srv := s.ensureServerLocked()
	s.ln = ln
	s.listenErr = ""
	s.state = stateRunning
	srv.setListener(ln)
	go srv.acceptLoop(ln)
	s.mu.Unlock()
	s.persist(map[string]any{"state": stateRunning})
	s.logf("tunnel started, listening on %s", addr)
	return nil
}

// stopTunnel closes the listener and all live connections, and persists
// state=stopped. The proxy server can be started again later.
func (s *tuiState) stopTunnel() error {
	s.mu.Lock()
	s.state = stateStopped
	s.ln = nil
	srv := s.server
	s.mu.Unlock()
	if srv != nil {
		srv.stopListener()
	}
	s.persist(map[string]any{"state": stateStopped})
	s.logf("tunnel stopped")
	return nil
}

// restartTunnel stops the current listener, closes live connections, and
// binds the configured address again.
func (s *tuiState) restartTunnel() error {
	s.mu.Lock()
	addr := s.listen
	if addr == "" {
		addr = "127.0.0.1:10780"
		s.listen = addr
	}
	srv := s.ensureServerLocked()
	srv.stopListener()
	s.ln = nil
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.listenErr = err.Error()
		s.state = stateStopped
		s.mu.Unlock()
		s.persist(map[string]any{"state": stateStopped})
		s.logf("tunnel restart failed: %v", err)
		return err
	}
	s.ln = ln
	s.listenErr = ""
	s.state = stateRunning
	srv.setListener(ln)
	go srv.acceptLoop(ln)
	s.mu.Unlock()
	s.persist(map[string]any{"state": stateRunning})
	s.logf("tunnel restarted, listening on %s", addr)
	return nil
}

// shutdown closes the listener and all live proxy connections.
func (s *tuiState) shutdown() {
	s.mu.Lock()
	if s.ln != nil {
		s.ln.Close()
		s.ln = nil
	}
	srv := s.server
	s.mu.Unlock()
	if srv != nil {
		srv.shutdown()
	}
}

// applyTarget switches to provider/region atomically: the new servers are
// fetched before anything changes, so a failed switch keeps the previous
// provider, region and upstream servers active. "optimal" resolves to the
// provider's default region.
func (s *tuiState) applyTarget(ctx context.Context, name, region string) error {
	s.mu.Lock()
	prov := s.providers[name]
	up := s.up
	s.mu.Unlock()
	if prov == nil {
		return fmt.Errorf("unknown provider %q", name)
	}
	if up == nil {
		return errors.New("upstream not initialised")
	}
	region = strings.TrimSpace(region)
	if region == "" || region == "optimal" {
		ri, err := prov.DefaultRegion(ctx)
		if err != nil {
			s.logf("%s: default region failed: %v", name, err)
			return err
		}
		region = ri.ID
	}
	servers, err := prov.Servers(ctx, region)
	if err != nil {
		s.logf("%s/%s failed: %v", name, region, err)
		return err
	}
	s.mu.Lock()
	s.provider = name
	s.region = region
	s.mu.Unlock()
	up.setRefresher(func(c context.Context) ([]serverConfig, error) { return prov.Servers(c, region) })
	// swap outside s.mu: onSwap calls logf which takes s.mu (would deadlock)
	up.swap(servers)
	s.persist(map[string]any{"provider": name, "region": region})
	s.logf("target %s/%s: %d servers", name, region, len(servers))
	return nil
}

// persist writes changes back to the config file so the next start resumes
// with the same target/listen. Failures are only logged; a read-only config
// must not break a live switch.
func (s *tuiState) persist(updates map[string]any) {
	if s.cfgPath == "" {
		return
	}
	if err := updateConfigFields(s.cfgPath, updates); err != nil {
		s.logf("save config: %v", err)
	}
}

// applyRegion switches the active provider's region (used by tests).
func (s *tuiState) applyRegion(ctx context.Context, region string) error {
	s.mu.Lock()
	name := s.provider
	s.mu.Unlock()
	return s.applyTarget(ctx, name, region)
}

// ---- bubbletea model ----

type mode int

const (
	modeMain mode = iota
	modeProvider
	modeRegion
	modePort
	modeDNS
	modeQuick
	modeCheck
)

type model struct {
	ctx       context.Context
	st        *tuiState
	mode      mode
	input     string
	filter    string
	choice    int
	providers []string // snapshot for the provider picker
	pending   string   // provider whose regions are listed in modeRegion
	regions   []regionInfo
	busy      bool
	status    string
	err       string
	dnsIP     string
	spin      int
	width     int
	height    int
	quitting  bool

	checks      map[string]checkResult // provider -> latest probe result
	checking    int                    // probes still running
	checkRun    int                    // guards results from an older run
	checkCh     chan checkResult
	checkCancel context.CancelFunc

	regChecks   map[string]checkResult // region key ("optimal" or id) -> latest probe
	regChecking int                    // region probes still running
	regRun      int                    // guards results from an older run
	regCh       chan regionCheckMsg
	regCancel   context.CancelFunc
}

type tickMsg struct{}

type regionsMsg struct {
	provider string
	regions  []regionInfo
	err      error
}

type switchMsg struct {
	target string
	err    error
}

type portMsg struct {
	addr string
	err  error
}

type tunnelMsg struct {
	action string
	err    error
}

type checkMsg struct {
	run int
	res checkResult
}

type checksDoneMsg struct{ run int }

type regionCheckMsg struct {
	run int
	key string
	res checkResult
}

type regionChecksDoneMsg struct{ run int }

func tickCmd() tea.Cmd {
	return tea.Tick(120*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{} })
}

func (m model) Init() tea.Cmd {
	return tickCmd()
}

// visibleWindow returns the [start,end) slice of total rows to show around choice.
func visibleWindow(total, choice, size int) (start, end int) {
	if total <= 0 {
		return 0, 0
	}
	if choice < 0 {
		choice = 0
	}
	if choice >= total {
		choice = total - 1
	}
	if total <= size {
		return 0, total
	}
	start = choice - size/2
	if start < 0 {
		start = 0
	}
	if start+size > total {
		start = total - size
	}
	return start, start + size
}

func (m model) filteredRegions() []regionInfo {
	f := strings.ToLower(strings.TrimSpace(m.filter))
	if f == "" {
		return m.regions
	}
	out := make([]regionInfo, 0, len(m.regions))
	for _, r := range m.regions {
		if strings.Contains(strings.ToLower(r.ID), f) ||
			strings.Contains(strings.ToLower(r.Name), f) ||
			strings.Contains(strings.ToLower(r.Country), f) {
			out = append(out, r)
		}
	}
	return out
}

func (m *model) rowCount() int {
	if m.mode == modeRegion {
		return 1 + len(m.filteredRegions())
	}
	return len(m.providers)
}

// startChecks probes every provider concurrently and streams results back
// through the bubbletea update loop. Used by the location picker and [5] check.
func (m *model) startChecks() tea.Cmd {
	if m.checkCancel != nil {
		m.checkCancel()
	}
	st := m.st
	run := m.checkRun + 1
	m.checkRun = run
	m.checks = make(map[string]checkResult, len(m.providers))
	type job struct {
		name string
		p    provider
	}
	var jobs []job
	for _, name := range m.providers {
		if p := st.providerNamed(name); p != nil {
			jobs = append(jobs, job{name, p})
		}
	}
	m.checking = len(jobs)
	ch := make(chan checkResult, len(jobs))
	m.checkCh = ch
	ctx, cancel := context.WithCancel(m.ctx)
	m.checkCancel = cancel
	dialer := st.dialer()
	go func() {
		var wg sync.WaitGroup
		for _, j := range jobs {
			wg.Add(1)
			go func(j job) {
				defer wg.Done()
				res := checkProviderWithDialer(ctx, j.p, dialer)
				res.Provider = j.name
				ch <- res
			}(j)
		}
		wg.Wait()
		close(ch)
	}()
	return waitCheckCmd(run, ch)
}

// stopChecks cancels in-flight provider probes and ignores any late results.
func (m *model) stopChecks() {
	if m.checkCancel != nil {
		m.checkCancel()
		m.checkCancel = nil
	}
	m.checkRun++
	m.checkCh = nil
	m.checking = 0
}

func waitCheckCmd(run int, ch chan checkResult) tea.Cmd {
	return func() tea.Msg {
		r, ok := <-ch
		if !ok {
			return checksDoneMsg{run: run}
		}
		return checkMsg{run: run, res: r}
	}
}

// startRegionChecks probes "optimal" plus every listed region of m.pending,
// concurrently (bounded) and streamed into the region picker.
func (m *model) startRegionChecks() tea.Cmd {
	if m.regCancel != nil {
		m.regCancel()
	}
	st := m.st
	p := st.providerNamed(m.pending)
	run := m.regRun + 1
	m.regRun = run
	m.regChecks = make(map[string]checkResult, len(m.regions)+1)
	if p == nil {
		m.regChecking = 0
		m.regCh = nil
		return nil
	}
	keys := make([]string, 0, len(m.regions)+1)
	keys = append(keys, "optimal")
	for _, r := range m.regions {
		keys = append(keys, r.ID)
	}
	m.regChecking = len(keys)
	ch := make(chan regionCheckMsg, len(keys))
	m.regCh = ch
	ctx, cancel := context.WithCancel(m.ctx)
	m.regCancel = cancel
	dialer := st.dialer()
	go func() {
		sem := make(chan struct{}, regionCheckConcurrency)
		var wg sync.WaitGroup
		for _, key := range keys {
			sem <- struct{}{}
			wg.Add(1)
			go func(key string) {
				defer wg.Done()
				defer func() { <-sem }()
				res := checkRegionWithDialer(ctx, p, key, dialer)
				ch <- regionCheckMsg{run: run, key: key, res: res}
			}(key)
		}
		wg.Wait()
		close(ch)
	}()
	return waitRegionCheckCmd(run, ch)
}

// stopRegionChecks cancels in-flight region probes and ignores late results.
func (m *model) stopRegionChecks() {
	if m.regCancel != nil {
		m.regCancel()
		m.regCancel = nil
	}
	m.regRun++
	m.regCh = nil
	m.regChecking = 0
}

func waitRegionCheckCmd(run int, ch chan regionCheckMsg) tea.Cmd {
	return func() tea.Msg {
		r, ok := <-ch
		if !ok {
			return regionChecksDoneMsg{run: run}
		}
		return r
	}
}

// resetRegionChoice puts the cursor on the first matching region when a
// filter is active, so typing a filter and pressing enter picks what was typed.
func (m *model) resetRegionChoice() {
	m.choice = 0
	if m.filter != "" && len(m.filteredRegions()) > 0 {
		m.choice = 1
	}
}

func (m *model) move(delta int) {
	rows := m.rowCount()
	if rows == 0 {
		m.choice = 0
		return
	}
	m.choice += delta
	if m.choice < 0 {
		m.choice = 0
	}
	if m.choice > rows-1 {
		m.choice = rows - 1
	}
}

func dropLastRune(s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return s
	}
	return string(r[:len(r)-1])
}

func (m model) viewMain(v tuiViewState) string {
	toggle, toggleHint := "start tunnel", "bind listener and route traffic through the proxy"
	if v.listening {
		toggle, toggleHint = "stop tunnel", "close listener and active connections"
	}
	rows := [][3]string{
		{"1", "location", "pick provider, then region (checks connectivity live)"},
		{"2", "listen addr", "change local port (HTTP + SOCKS5)"},
		{"3", "DNS", "custom resolver (empty = system)"},
		{"4", "quick switch", "type <provider>/<region>"},
		{"5", "check", "probe all providers (enter on a row to switch)"},
		{"s", toggle, toggleHint},
		{"r", "restart tunnel", "stop, reconnect and start listener again"},
		{"q", "quit", ""},
	}
	var b strings.Builder
	for _, r := range rows {
		b.WriteString(" " + tuiKey.Render("["+r[0]+"]") + " " + fmt.Sprintf("%-14s", r[1]))
		if r[2] != "" {
			b.WriteString(" " + tuiDim.Render(r[2]))
		}
		b.WriteString("\n")
	}
	if m.busy {
		b.WriteString("\n" + tuiDim.Render("working... keys are disabled while switching") + "\n")
	}
	return b.String()
}

// probeCell renders one provider/region connectivity status cell.
func probeCell(r checkResult, have, running bool) string {
	switch {
	case have && r.OK:
		return tuiOK.Render("OK  ") + " " + tuiDim.Render(fmt.Sprintf("%-6s", r.Latency.Round(10*time.Millisecond)))
	case have:
		detail := r.Detail
		if detail == "" {
			detail = "failed"
		}
		return tuiErr.Render("FAIL") + " " + tuiDim.Render(fmt.Sprintf("%-34s", truncate([]byte(detail), 34)))
	case running:
		return tuiDim.Render("checking...")
	default:
		return tuiDim.Render("   -   ")
	}
}

func (m model) viewProvider(v tuiViewState) string {
	var b strings.Builder
	b.WriteString(tuiLabel.Render("pick provider") + tuiDim.Render("   ↑/↓ move · enter select · r re-check · esc back") + "\n\n")
	rows := len(m.providers)
	start, end := visibleWindow(rows, m.choice, listWindow)
	if start > 0 {
		b.WriteString(tuiDim.Render(fmt.Sprintf("  ↑ %d more", start)) + "\n")
	}
	for i := start; i < end; i++ {
		name := m.providers[i]
		r, have := m.checks[name]
		row := fmt.Sprintf("%-12s ", name) + probeCell(r, have, m.checking > 0)
		if name == v.provider {
			row += "  " + tuiOK.Render("(active)")
		}
		if i == m.choice {
			b.WriteString(tuiCursor.Render(" > ") + row + "\n")
		} else {
			b.WriteString("   " + row + "\n")
		}
	}
	if end < rows {
		b.WriteString(tuiDim.Render(fmt.Sprintf("  ↓ %d more", rows-end)) + "\n")
	}
	if m.checking > 0 {
		b.WriteString("\n" + tuiKey.Render(spinnerFrames[m.spin%len(spinnerFrames)]+" ") + fmt.Sprintf("%d providers left...", m.checking) + "\n")
	} else if len(m.checks) > 0 {
		ok := 0
		for _, r := range m.checks {
			if r.OK {
				ok++
			}
		}
		b.WriteString("\n" + fmt.Sprintf("%d/%d providers working", ok, len(m.checks)) + "\n")
	}
	return b.String()
}

func (m model) viewRegion(v tuiViewState) string {
	list := m.filteredRegions()
	rows := 1 + len(list)
	start, end := visibleWindow(rows, m.choice, listWindow)
	var b strings.Builder
	b.WriteString(tuiLabel.Render("pick region for "+m.pending) + tuiDim.Render("   type to filter · ↑/↓ select · ctrl+r re-check · esc back") + "\n")
	if m.filter != "" {
		b.WriteString(tuiDim.Render(fmt.Sprintf("filter: %q   %d/%d matches", m.filter, len(list), len(m.regions))) + "\n")
	} else {
		b.WriteString(tuiDim.Render(fmt.Sprintf("%d regions", len(m.regions))) + "\n")
	}
	b.WriteString("\n")
	rowAt := func(i int) string {
		key, row := "optimal", "optimal  (provider default)"
		if i > 0 {
			r := list[i-1]
			key = r.ID
			row = fmt.Sprintf("%-12s %-24s %-18s", r.ID, r.Name, r.Country)
			if m.pending == v.provider && r.ID == v.region {
				row += " " + tuiOK.Render("(active)")
			}
		}
		cr, have := m.regChecks[key]
		row += "  " + probeCell(cr, have, m.regChecking > 0 || m.regCh != nil)
		return row
	}
	if start > 0 {
		b.WriteString(tuiDim.Render(fmt.Sprintf("  ↑ %d more", start)) + "\n")
	}
	for i := start; i < end; i++ {
		if i == m.choice {
			b.WriteString(tuiCursor.Render(" > ") + rowAt(i) + "\n")
		} else {
			b.WriteString("   " + rowAt(i) + "\n")
		}
	}
	if end < rows {
		b.WriteString(tuiDim.Render(fmt.Sprintf("  ↓ %d more", rows-end)) + "\n")
	}
	if m.regChecking > 0 {
		b.WriteString("\n" + tuiKey.Render(spinnerFrames[m.spin%len(spinnerFrames)]+" ") + fmt.Sprintf("%d regions left...", m.regChecking) + "\n")
	} else if len(m.regChecks) > 0 {
		ok := 0
		for _, r := range m.regChecks {
			if r.OK {
				ok++
			}
		}
		b.WriteString("\n" + fmt.Sprintf("%d/%d regions working", ok, len(m.regChecks)) + "\n")
	}
	return b.String()
}

func (m model) viewCheck() string {
	var b strings.Builder
	b.WriteString(tuiLabel.Render("check providers") + tuiDim.Render("   ↑/↓ move · enter switch · r re-check · esc back") + "\n\n")
	rows := len(m.providers)
	start, end := visibleWindow(rows, m.choice, listWindow+4)
	if start > 0 {
		b.WriteString(tuiDim.Render(fmt.Sprintf("  ↑ %d more", start)) + "\n")
	}
	for i := start; i < end; i++ {
		name := m.providers[i]
		row := fmt.Sprintf("%-12s ", name)
		if r, ok := m.checks[name]; ok {
			if r.OK {
				row += tuiOK.Render("OK  ") + " " + tuiDim.Render(r.Region+"  "+r.Latency.Round(10*time.Millisecond).String())
			} else {
				row += tuiErr.Render("FAIL") + " " + tuiDim.Render(truncate([]byte(r.Detail), 70))
			}
		} else {
			row += tuiDim.Render("checking...")
		}
		if i == m.choice {
			b.WriteString(tuiCursor.Render(" > ") + row + "\n")
		} else {
			b.WriteString("   " + row + "\n")
		}
	}
	if end < rows {
		b.WriteString(tuiDim.Render(fmt.Sprintf("  ↓ %d more", rows-end)) + "\n")
	}
	if m.checking > 0 {
		b.WriteString("\n" + tuiKey.Render(spinnerFrames[m.spin%len(spinnerFrames)]+" ") + fmt.Sprintf("%d providers left...", m.checking) + "\n")
	} else if len(m.checks) > 0 {
		ok := 0
		for _, r := range m.checks {
			if r.OK {
				ok++
			}
		}
		b.WriteString("\n" + fmt.Sprintf("%d/%d providers working", ok, len(m.checks)) + "\n")
	}
	return b.String()
}

func (m model) viewInput(label, hint string) string {
	return tuiLabel.Render(label) + "\n" +
		tuiDim.Render("   "+hint+"   (enter apply · esc cancel)") + "\n\n" +
		" > " + m.input + tuiKey.Render("▌") + "\n"
}

func (m model) View() string {
	v := m.st.snapshot()
	var b strings.Builder

	sepW := m.width - 1
	if sepW < 20 {
		sepW = 79
	}
	if sepW > 120 {
		sepW = 120
	}
	sep := tuiDim.Render(strings.Repeat("─", sepW))

	b.WriteString(tuiTitle.Render("okvpn") + " " + tuiDim.Render(version) + "  ")
	if v.premium {
		b.WriteString(tuiOK.Render("premium"))
	} else {
		b.WriteString(tuiDim.Render("free"))
	}
	b.WriteString("  ")
	if v.listening {
		b.WriteString(tuiOK.Render("● listening"))
	} else {
		b.WriteString(tuiErr.Render("○ stopped"))
	}
	b.WriteString("\n")
	b.WriteString(tuiLabel.Render("target  ") + tuiKey.Render(v.provider+"/"+v.region))
	b.WriteString(tuiDim.Render("    listen  ") + v.listen)
	dns := m.dnsIP
	if dns == "" {
		dns = "system"
	}
	b.WriteString(tuiDim.Render("    dns  ") + dns + "\n")
	if v.listenErr != "" {
		b.WriteString(tuiErr.Render("listen error: "+v.listenErr) + "\n")
	}
	b.WriteString(sep + "\n")

	if m.busy {
		b.WriteString(tuiKey.Render(spinnerFrames[m.spin%len(spinnerFrames)]+" ") + m.status + "\n")
	} else if m.err != "" {
		b.WriteString(tuiErr.Render("! "+m.err) + "\n")
	}
	b.WriteString("\n")

	switch m.mode {
	case modeMain:
		b.WriteString(m.viewMain(v))
	case modeProvider:
		b.WriteString(m.viewProvider(v))
	case modeRegion:
		b.WriteString(m.viewRegion(v))
	case modePort:
		b.WriteString(m.viewInput("listen address (port or host:port)", "e.g. 1080 or 127.0.0.1:1080"))
	case modeDNS:
		b.WriteString(m.viewInput("DNS server IP (empty = system default)", "e.g. 1.1.1.1 or 8.8.8.8"))
	case modeQuick:
		b.WriteString(m.viewInput("quick switch: <provider>/<region>", "e.g. urban/us or veepn/nl"))
	case modeCheck:
		b.WriteString(m.viewCheck())
	}

	if len(v.logs) > 0 {
		b.WriteString("\n" + sep + "\n")
		b.WriteString(tuiDim.Render("recent log") + "\n")
		for _, l := range v.logs {
			b.WriteString(tuiDim.Render("  "+l) + "\n")
		}
	}
	return b.String()
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case tickMsg:
		if m.busy || m.checking > 0 || m.regChecking > 0 {
			m.spin++
		}
		return m, tickCmd()
	case checkMsg:
		if msg.run != m.checkRun {
			return m, nil
		}
		if m.checks == nil {
			m.checks = map[string]checkResult{}
		}
		m.checks[msg.res.Provider] = msg.res
		if m.checking > 0 {
			m.checking--
		}
		if m.checkCh != nil {
			return m, waitCheckCmd(msg.run, m.checkCh)
		}
		return m, nil
	case checksDoneMsg:
		if msg.run != m.checkRun {
			return m, nil
		}
		if m.checkCancel != nil {
			m.checkCancel()
			m.checkCancel = nil
		}
		m.checkCh = nil
		m.checking = 0
		return m, nil
	case regionCheckMsg:
		if msg.run != m.regRun {
			return m, nil
		}
		if m.regChecks == nil {
			m.regChecks = map[string]checkResult{}
		}
		m.regChecks[msg.key] = msg.res
		if m.regChecking > 0 {
			m.regChecking--
		}
		if m.regCh != nil {
			return m, waitRegionCheckCmd(msg.run, m.regCh)
		}
		return m, nil
	case regionChecksDoneMsg:
		if msg.run != m.regRun {
			return m, nil
		}
		if m.regCancel != nil {
			m.regCancel()
			m.regCancel = nil
		}
		m.regCh = nil
		m.regChecking = 0
		return m, nil
	case regionsMsg:
		if msg.provider != m.pending {
			return m, nil
		}
		m.busy = false
		m.status = ""
		if msg.err != nil {
			m.err = fmt.Sprintf("regions for %s: %v", msg.provider, msg.err)
			m.mode = modeMain
			return m, nil
		}
		m.regions = msg.regions
		m.filter = ""
		m.choice = 0
		m.mode = modeRegion
		m.err = ""
		return m, m.startRegionChecks()
	case switchMsg:
		m.busy = false
		m.status = ""
		if msg.err != nil {
			m.err = msg.err.Error()
		} else {
			m.err = ""
		}
		return m, nil
	case portMsg:
		m.busy = false
		m.status = ""
		if msg.err != nil {
			m.err = "listen: " + msg.err.Error()
		} else {
			m.err = ""
			m.st.persist(map[string]any{"listen": msg.addr})
		}
		return m, nil
	case tunnelMsg:
		m.busy = false
		m.status = ""
		if msg.err != nil {
			m.err = "tunnel " + msg.action + ": " + msg.err.Error()
		} else {
			m.err = ""
		}
		return m, nil
	case tea.KeyMsg:
		return m, m.handleKey(msg)
	}
	return m, nil
}

func (m *model) handleKey(msg tea.KeyMsg) tea.Cmd {
	key := msg.String()
	if key == "ctrl+c" {
		m.quitting = true
		return tea.Quit
	}
	switch m.mode {
	case modeMain:
		if m.busy {
			if key == "q" {
				m.quitting = true
				return tea.Quit
			}
			return nil
		}
		switch key {
		case "q":
			m.quitting = true
			return tea.Quit
		case "s":
			action := "start"
			if m.st.isRunning() {
				action = "stop"
			}
			return m.beginTunnelAction(action)
		case "r":
			return m.beginTunnelAction("restart")
		case "1":
			m.stopRegionChecks()
			m.providers = m.st.providerOrder()
			active := m.st.activeTarget()
			m.choice = 0
			for i, n := range m.providers {
				if n == active.provider {
					m.choice = i
				}
			}
			m.pending = ""
			m.filter = ""
			m.err = ""
			m.mode = modeProvider
			return m.startChecks()
		case "2":
			m.mode = modePort
			m.input = m.st.currentListen()
			m.err = ""
		case "3":
			m.mode = modeDNS
			m.input = m.dnsIP
			m.err = ""
		case "4":
			m.mode = modeQuick
			m.input = ""
			m.err = ""
		case "5":
			m.providers = m.st.providerOrder()
			m.mode = modeCheck
			m.err = ""
			active := m.st.activeTarget()
			m.choice = 0
			for i, n := range m.providers {
				if n == active.provider {
					m.choice = i
				}
			}
			return m.startChecks()
		}
	case modeProvider:
		switch key {
		case "esc":
			m.stopChecks()
			m.mode = modeMain
			m.err = ""
		case "r":
			return m.startChecks()
		case "up":
			m.move(-1)
		case "down":
			m.move(1)
		case "enter":
			if len(m.providers) == 0 {
				m.mode = modeMain
				return nil
			}
			name := m.providers[m.choice]
			m.pending = name
			m.busy = true
			m.status = "loading regions for " + name + "..."
			m.mode = modeMain
			m.err = ""
			return m.loadRegionsCmd(name)
		}
	case modeRegion:
		switch key {
		case "esc":
			m.stopRegionChecks()
			m.mode = modeProvider
			m.filter = ""
			m.choice = 0
			m.err = ""
		case "ctrl+r":
			return m.startRegionChecks()
		case "up":
			m.move(-1)
		case "down":
			m.move(1)
		case "enter":
			list := m.filteredRegions()
			region := "optimal"
			if m.choice > 0 && m.choice <= len(list) {
				region = list[m.choice-1].ID
			}
			m.stopRegionChecks()
			return m.beginSwitch(m.pending, region)
		case "backspace", "ctrl+h":
			if m.filter != "" {
				m.filter = dropLastRune(m.filter)
				m.resetRegionChoice()
			}
		case "ctrl+u":
			m.filter = ""
			m.choice = 0
		default:
			if len(msg.Runes) > 0 {
				for _, r := range msg.Runes {
					if r >= 32 {
						m.filter += string(r)
					}
				}
				m.resetRegionChoice()
			}
		}
	case modeCheck:
		switch key {
		case "esc":
			m.stopChecks()
			m.mode = modeMain
			m.err = ""
		case "q":
			m.quitting = true
			return tea.Quit
		case "r":
			return m.startChecks()
		case "up":
			m.move(-1)
		case "down":
			m.move(1)
		case "enter":
			if len(m.providers) == 0 {
				m.mode = modeMain
				return nil
			}
			m.stopChecks()
			return m.beginSwitch(m.providers[m.choice], "optimal")
		}
	case modePort, modeDNS, modeQuick:
		switch key {
		case "esc":
			m.mode = modeMain
			m.input = ""
			m.err = ""
		case "backspace", "ctrl+h":
			m.input = dropLastRune(m.input)
		case "ctrl+u":
			m.input = ""
		case "enter":
			return m.submitInput()
		default:
			for _, r := range msg.Runes {
				if r >= 32 {
					m.input += string(r)
				}
			}
		}
	}
	return nil
}

func (m *model) beginTunnelAction(action string) tea.Cmd {
	if m.busy {
		return nil
	}
	status := map[string]string{
		"start":   "starting tunnel...",
		"stop":    "stopping tunnel...",
		"restart": "restarting tunnel...",
	}[action]
	m.busy = true
	m.status = status
	m.mode = modeMain
	m.err = ""
	st := m.st
	return func() tea.Msg {
		var err error
		switch action {
		case "start":
			err = st.startTunnel()
		case "stop":
			err = st.stopTunnel()
		case "restart":
			err = st.restartTunnel()
		}
		return tunnelMsg{action: action, err: err}
	}
}

func (m *model) beginSwitch(provider, region string) tea.Cmd {
	m.stopRegionChecks()
	if provider == "" {
		m.err = "empty provider"
		return nil
	}
	m.busy = true
	m.status = "switching to " + provider + "/" + region + "..."
	m.mode = modeMain
	m.err = ""
	st, ctx := m.st, m.ctx
	return func() tea.Msg {
		return switchMsg{target: provider + "/" + region, err: st.applyTarget(ctx, provider, region)}
	}
}

func (m *model) loadRegionsCmd(name string) tea.Cmd {
	st, ctx := m.st, m.ctx
	return func() tea.Msg {
		p := st.providerNamed(name)
		if p == nil {
			return regionsMsg{provider: name, err: errors.New("unknown provider")}
		}
		regs, err := p.Regions(ctx)
		return regionsMsg{provider: name, regions: regs, err: err}
	}
}

func (m *model) submitInput() tea.Cmd {
	switch m.mode {
	case modePort:
		in := strings.TrimSpace(m.input)
		if in == "" {
			m.err = "listen address required"
			return nil
		}
		addr := normalizeListen(in)
		m.busy = true
		m.status = "applying listen " + addr + "..."
		m.mode = modeMain
		m.err = ""
		st := m.st
		stopped := st.isStopped()
		return func() tea.Msg {
			if stopped {
				return portMsg{addr: addr, err: st.setListen(addr)}
			}
			return portMsg{addr: addr, err: st.restartListener(addr)}
		}
	case modeDNS:
		ip := strings.TrimSpace(m.input)
		if ip != "" && net.ParseIP(ip) == nil {
			m.err = "invalid IP: " + ip
			return nil
		}
		if m.st.server != nil {
			m.st.server.setDNS(ip)
		}
		m.dnsIP = ip
		if ip == "" {
			m.st.logf("DNS reset to system default")
		} else {
			m.st.logf("DNS set to %s", ip)
		}
		m.st.persist(map[string]any{"dns": ip})
		m.mode = modeMain
		m.err = ""
		return nil
	case modeQuick:
		spec := strings.TrimSpace(m.input)
		if spec == "" {
			m.mode = modeMain
			return nil
		}
		provider, region, ok := splitTarget(spec)
		if !ok {
			provider, region = spec, "optimal"
		}
		if provider == "" {
			m.err = fmt.Sprintf("invalid target %q (want <provider>/<region>)", spec)
			return nil
		}
		if m.st.providerNamed(provider) == nil {
			m.err = fmt.Sprintf("unknown provider %q", provider)
			return nil
		}
		if region == "" {
			region = "optimal"
		}
		m.input = ""
		return m.beginSwitch(provider, region)
	}
	return nil
}

// normalizeListen pads a bare port or host into host:port.
func normalizeListen(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "127.0.0.1:10780"
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	if _, err := strconv.Atoi(s); err == nil {
		return net.JoinHostPort("127.0.0.1", s)
	}
	return s
}

// runTUI drives the interactive UI; it returns when the user quits.
func runTUI(ctx context.Context, ps *proxyServer, cfg appConfig, up *upstream, ui uiInit) {
	state := cfg.State
	if state == "" {
		state = stateRunning
	}
	st := &tuiState{
		up:        up,
		server:    ps,
		cfgPath:   ui.cfgPath,
		listen:    cfg.Listen,
		provider:  ui.provider,
		region:    ui.region,
		premium:   ui.premium,
		state:     state,
		providers: ui.providers,
		order:     ui.order,
	}
	// debug log next to the exe
	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	if f, err := os.OpenFile(filepath.Join(exeDir, "okvpn.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		st.logFile = f
		st.logf("=== session start, target %s/%s ===", ui.provider, ui.region)
		defer f.Close()
	}
	if cfg.State == stateStopped {
		st.logf("tunnel stopped (state=stopped)")
	} else if err := st.startTunnel(); err != nil {
		log.Fatalf("listen: %v", err)
	}
	st.logf("target %s/%s", ui.provider, ui.region)

	// hook upstream dial logging
	up.onSwap = func(n int) { st.logf("upstream servers swapped (%d)", n) }

	m := model{ctx: ctx, st: st, dnsIP: cfg.DNS}
	prog := tea.NewProgram(m, tea.WithAltScreen())
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done(): // SIGTERM/SIGINT (headless signal path)
			prog.Quit()
		case <-done:
		}
	}()
	if _, err := prog.Run(); err != nil {
		close(done)
		st.shutdown()
		log.Fatalf("tui: %v", err)
	}
	close(done)
	st.logf("shutting down")
	st.shutdown()
	log.Println("bye")
}
