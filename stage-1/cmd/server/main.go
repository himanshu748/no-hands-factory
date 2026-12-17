package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	exportFormatVersion = "exposure-stage1-v1"
	maxBodyBytes        = 4 << 20
)

var (
	idPattern      = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	packagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
)

type Service struct {
	mu        sync.Mutex
	state     *State
	statePath string
}

type State struct {
	ResetBase          ResetState                               `json:"reset_base"`
	Teams              map[string]*TeamRecord                   `json:"teams"`
	Deployments        map[string]*DeploymentRecord             `json:"deployments"`
	FeedToken          string                                   `json:"feed_token"`
	ScannerToken       string                                   `json:"scanner_token"`
	OpsToken           string                                   `json:"ops_token"`
	TokenHistory       map[string]bool                          `json:"token_history"`
	HighestAcceptedDay int                                      `json:"highest_accepted_day"`
	Releases           map[string]map[string]bool               `json:"releases"`
	Advisories         map[string]*Advisory                     `json:"advisories"`
	Scans              map[string]*ScanState                    `json:"scans"`
	Changes            map[string][]DeploymentChange            `json:"changes"`
	OpenExposures      map[string]*OpenExposure                 `json:"open_exposures"`
	ExposureHistory    []ExposureHistoryRecord                  `json:"exposure_history"`
	Plans              map[int]*Plan                            `json:"plans"`
	Idempotency        map[string]map[string]*IdempotencyRecord `json:"idempotency"`
	NextChangeSeq      int                                      `json:"next_change_seq"`
	ReleaseEvents      []ReleaseEvent                           `json:"release_events"`
	AdvisoryEvents     []AdvisoryEvent                          `json:"advisory_events"`
	ExploitedEvents    []ExploitedEvent                         `json:"exploited_events"`
	ScanEvents         []ScanEvent                              `json:"scan_events"`
	ChangeEvents       []ChangeEvent                            `json:"change_events"`
	TokenEvents        []TokenEvent                             `json:"token_events"`
	PlanEvents         []Plan                                   `json:"plan_events"`
}

type PersistedDocument struct {
	Format string `json:"format"`
	State  *State `json:"state"`
}

type ResetState struct {
	Teams        []ResetTeam       `json:"teams"`
	Deployments  []ResetDeployment `json:"deployments"`
	FeedToken    string            `json:"feed_token"`
	ScannerToken string            `json:"scanner_token"`
	OpsToken     string            `json:"ops_token"`
}

type TeamRecord struct {
	TeamID string `json:"team_id"`
	Token  string `json:"token"`
}

type DeploymentRecord struct {
	DeploymentID    string `json:"deployment_id"`
	TeamID          string `json:"team_id"`
	BaseCriticality int    `json:"base_criticality"`
	BaseWindows     []int  `json:"base_windows"`
}

type Advisory struct {
	AdvisoryID   string      `json:"advisory_id"`
	Package      string      `json:"package"`
	Ranges       []RangeSpec `json:"ranges"`
	Severity     int         `json:"severity"`
	Likelihood   int         `json:"likelihood"`
	PublishedDay int         `json:"published_day"`
	ExploitedDay *int        `json:"exploited_day"`
}

type RangeSpec struct {
	Introduced *string `json:"introduced"`
	Fixed      *string `json:"fixed"`
}

type ScanState struct {
	Packages    map[string]string `json:"packages"`
	LastScanDay *int              `json:"last_scan_day"`
}

type DeploymentChange struct {
	Day         int   `json:"day"`
	Criticality *int  `json:"criticality"`
	Windows     []int `json:"windows"`
	Seq         int   `json:"seq"`
}

type OpenExposure struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	OpenedDay    int    `json:"opened_day"`
	FixBy        int    `json:"fix_by"`
	HistoryIndex int    `json:"history_index"`
}

type ExposureHistoryRecord struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	OpenedDay    int    `json:"opened_day"`
	FixBy        int    `json:"fix_by"`
	ClosedDay    *int   `json:"closed_day"`
}

type Plan struct {
	Day      int       `json:"day"`
	Slots    int       `json:"slots"`
	Upgrades []Upgrade `json:"upgrades"`
}

type Upgrade struct {
	DeploymentID string `json:"deployment_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
}

type IdempotencyRecord struct {
	Path          string          `json:"path"`
	BodyCanonical string          `json:"body_canonical"`
	Status        int             `json:"status"`
	Body          json.RawMessage `json:"body"`
}

type ReleaseEvent struct {
	Package string `json:"package"`
	Version string `json:"version"`
	Day     int    `json:"day"`
}

type AdvisoryEvent struct {
	Advisory Advisory `json:"advisory"`
}

type ExploitedEvent struct {
	AdvisoryID string `json:"advisory_id"`
	Day        int    `json:"day"`
}

type ScanEvent struct {
	DeploymentID string           `json:"deployment_id"`
	Day          int              `json:"day"`
	Packages     []PackageVersion `json:"packages"`
}

type ChangeEvent struct {
	DeploymentID string `json:"deployment_id"`
	Day          int    `json:"day"`
	Criticality  *int   `json:"criticality"`
	Windows      []int  `json:"windows"`
}

type TokenEvent struct {
	Target string `json:"target"`
	Day    int    `json:"day"`
}

type Principal struct {
	Kind   string
	TeamID string
}

func (p Principal) CallerID() string {
	if p.Kind == "team" {
		return "team:" + p.TeamID
	}
	return p.Kind
}

type errorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type ResetRequest struct {
	Teams        []ResetTeam       `json:"teams"`
	Deployments  []ResetDeployment `json:"deployments"`
	FeedToken    string            `json:"feed_token"`
	ScannerToken string            `json:"scanner_token"`
	OpsToken     string            `json:"ops_token"`
}

type ResetTeam struct {
	TeamID string `json:"team_id"`
	Token  string `json:"token"`
}

type ResetDeployment struct {
	DeploymentID string `json:"deployment_id"`
	TeamID       string `json:"team_id"`
	Criticality  int    `json:"criticality"`
	Windows      []int  `json:"windows"`
}

type ReleaseRequest struct {
	Package string `json:"package"`
	Version string `json:"version"`
	Day     *int   `json:"day"`
}

type AdvisoryRequest struct {
	AdvisoryID string      `json:"advisory_id"`
	Package    string      `json:"package"`
	Ranges     []RangeSpec `json:"ranges"`
	Severity   *int        `json:"severity"`
	Likelihood *int        `json:"likelihood"`
	Day        *int        `json:"day"`
}

type ExploitedRequest struct {
	Day *int `json:"day"`
}

type PackageVersion struct {
	Package string `json:"package"`
	Version string `json:"version"`
}

type ScanRequest struct {
	Day      *int             `json:"day"`
	Packages []PackageVersion `json:"packages"`
}

type ChangeRequest struct {
	Day         *int  `json:"day"`
	Criticality *int  `json:"criticality"`
	Windows     []int `json:"windows"`
}

type TokensRequest struct {
	TeamID  *string `json:"team_id"`
	Role    *string `json:"role"`
	Feed    *bool   `json:"feed"`
	Scanner *bool   `json:"scanner"`
	Token   string  `json:"token"`
	Day     *int    `json:"day"`
}

type PlansRequest struct {
	Day   *int `json:"day"`
	Slots *int `json:"slots"`
}

type semver struct {
	major int64
	minor int64
	patch int64
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	stateFile := os.Getenv("STATE_FILE")
	if stateFile == "" {
		stateFile = "/data/state.json"
	}

	svc, err := NewService(stateFile)
	if err != nil {
		log.Fatalf("failed to initialize service: %v", err)
	}

	httpServer := &http.Server{
		Addr:              ":" + port,
		Handler:           svc,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("Exposure service listening on %s", httpServer.Addr)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func NewService(statePath string) (*Service, error) {
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		return nil, err
	}
	st, err := loadState(statePath)
	if err != nil {
		return nil, err
	}
	return &Service{state: st, statePath: statePath}, nil
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/health" && r.Method == http.MethodGet:
		s.writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
		return
	case path == "/_test/reset" && r.Method == http.MethodPost:
		s.handleReset(w, r)
		return
	case path == "/_test/export" && r.Method == http.MethodGet:
		s.handleExport(w, r)
		return
	case path == "/_test/import" && r.Method == http.MethodPost:
		s.handleImport(w, r)
		return
	case path == "/tokens" && r.Method == http.MethodPost:
		s.handleTokens(w, r)
		return
	case path == "/releases" && r.Method == http.MethodPost:
		s.handleReleases(w, r)
		return
	case path == "/advisories" && r.Method == http.MethodPost:
		s.handleAdvisories(w, r)
		return
	case path == "/exposures" && r.Method == http.MethodGet:
		s.handleExposures(w, r)
		return
	case path == "/plans" && r.Method == http.MethodPost:
		s.handlePlans(w, r)
		return
	case path == "/summary" && r.Method == http.MethodGet:
		s.handleSummary(w, r)
		return
	}

	parts := splitPath(path)
	if len(parts) == 2 && parts[0] == "advisories" && r.Method == http.MethodGet {
		s.handleGetAdvisory(w, r, parts[1])
		return
	}
	if len(parts) == 3 && parts[0] == "advisories" && parts[2] == "exploited" && r.Method == http.MethodPost {
		s.handleExploited(w, r, parts[1])
		return
	}
	if len(parts) == 2 && parts[0] == "deployments" && r.Method == http.MethodGet {
		s.handleGetDeployment(w, r, parts[1])
		return
	}
	if len(parts) == 3 && parts[0] == "deployments" && parts[2] == "scans" && r.Method == http.MethodPost {
		s.handleScans(w, r, parts[1])
		return
	}
	if len(parts) == 3 && parts[0] == "deployments" && parts[2] == "changes" && r.Method == http.MethodPost {
		s.handleChanges(w, r, parts[1])
		return
	}

	s.writeError(w, http.StatusNotFound, "not_found", "not found")
}

func splitPath(path string) []string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, "/")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}

func loadState(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return newEmptyState(), nil
		}
		return nil, err
	}
	var doc PersistedDocument
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("invalid state file: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return nil, fmt.Errorf("invalid state file: %w", err)
	}
	if doc.Format != exportFormatVersion || doc.State == nil {
		return nil, fmt.Errorf("invalid state file format")
	}
	if err := validateImportedState(doc.State); err != nil {
		return nil, fmt.Errorf("invalid state content: %w", err)
	}
	normalizeState(doc.State)
	return doc.State, nil
}

func newEmptyState() *State {
	return &State{
		ResetBase:          ResetState{},
		Teams:              map[string]*TeamRecord{},
		Deployments:        map[string]*DeploymentRecord{},
		TokenHistory:       map[string]bool{},
		HighestAcceptedDay: 0,
		Releases:           map[string]map[string]bool{},
		Advisories:         map[string]*Advisory{},
		Scans:              map[string]*ScanState{},
		Changes:            map[string][]DeploymentChange{},
		OpenExposures:      map[string]*OpenExposure{},
		ExposureHistory:    []ExposureHistoryRecord{},
		Plans:              map[int]*Plan{},
		Idempotency:        map[string]map[string]*IdempotencyRecord{},
		ReleaseEvents:      []ReleaseEvent{},
		AdvisoryEvents:     []AdvisoryEvent{},
		ExploitedEvents:    []ExploitedEvent{},
		ScanEvents:         []ScanEvent{},
		ChangeEvents:       []ChangeEvent{},
		TokenEvents:        []TokenEvent{},
		PlanEvents:         []Plan{},
	}
}

func normalizeState(st *State) {
	if st.Teams == nil {
		st.Teams = map[string]*TeamRecord{}
	}
	if st.Deployments == nil {
		st.Deployments = map[string]*DeploymentRecord{}
	}
	if st.TokenHistory == nil {
		st.TokenHistory = map[string]bool{}
	}
	if st.Releases == nil {
		st.Releases = map[string]map[string]bool{}
	}
	if st.Advisories == nil {
		st.Advisories = map[string]*Advisory{}
	}
	if st.Scans == nil {
		st.Scans = map[string]*ScanState{}
	}
	if st.Changes == nil {
		st.Changes = map[string][]DeploymentChange{}
	}
	if st.OpenExposures == nil {
		st.OpenExposures = map[string]*OpenExposure{}
	}
	if st.Plans == nil {
		st.Plans = map[int]*Plan{}
	}
	if st.Idempotency == nil {
		st.Idempotency = map[string]map[string]*IdempotencyRecord{}
	}
	if st.ReleaseEvents == nil {
		st.ReleaseEvents = []ReleaseEvent{}
	}
	if st.AdvisoryEvents == nil {
		st.AdvisoryEvents = []AdvisoryEvent{}
	}
	if st.ExploitedEvents == nil {
		st.ExploitedEvents = []ExploitedEvent{}
	}
	if st.ScanEvents == nil {
		st.ScanEvents = []ScanEvent{}
	}
	if st.ChangeEvents == nil {
		st.ChangeEvents = []ChangeEvent{}
	}
	if st.TokenEvents == nil {
		st.TokenEvents = []TokenEvent{}
	}
	if st.PlanEvents == nil {
		st.PlanEvents = []Plan{}
	}
	for depID := range st.Deployments {
		if _, ok := st.Scans[depID]; !ok {
			st.Scans[depID] = &ScanState{Packages: map[string]string{}}
		}
	}
	for depID, scan := range st.Scans {
		if scan == nil {
			st.Scans[depID] = &ScanState{Packages: map[string]string{}}
			continue
		}
		if scan.Packages == nil {
			scan.Packages = map[string]string{}
		}
	}
}

func validateImportedState(st *State) error {
	if st == nil {
		return fmt.Errorf("missing state")
	}
	normalizeState(st)
	if st.HighestAcceptedDay < 0 {
		return fmt.Errorf("highest day invalid")
	}

	teamIDs := map[string]bool{}
	for id, team := range st.Teams {
		if team == nil || team.TeamID != id || !isValidID(id) || team.Token == "" {
			return fmt.Errorf("invalid teams")
		}
		if teamIDs[id] {
			return fmt.Errorf("duplicate team id")
		}
		teamIDs[id] = true
	}

	depIDs := map[string]bool{}
	for id, dep := range st.Deployments {
		if dep == nil || dep.DeploymentID != id || !isValidID(id) || !teamIDs[dep.TeamID] {
			return fmt.Errorf("invalid deployments")
		}
		if dep.BaseCriticality < 1 || dep.BaseCriticality > 5 {
			return fmt.Errorf("invalid deployment criticality")
		}
		if err := validateWindows(dep.BaseWindows); err != nil {
			return fmt.Errorf("invalid deployment windows")
		}
		if depIDs[id] {
			return fmt.Errorf("duplicate deployment id")
		}
		depIDs[id] = true
	}

	if st.FeedToken == "" || st.ScannerToken == "" || st.OpsToken == "" {
		return fmt.Errorf("missing core tokens")
	}

	currentTokens := map[string]bool{}
	addCurrent := func(token string) error {
		if currentTokens[token] {
			return fmt.Errorf("duplicate current token")
		}
		currentTokens[token] = true
		return nil
	}
	if err := addCurrent(st.FeedToken); err != nil {
		return err
	}
	if err := addCurrent(st.ScannerToken); err != nil {
		return err
	}
	if err := addCurrent(st.OpsToken); err != nil {
		return err
	}
	for _, team := range st.Teams {
		if err := addCurrent(team.Token); err != nil {
			return err
		}
	}

	for token := range currentTokens {
		if !st.TokenHistory[token] {
			return fmt.Errorf("token history missing current token")
		}
	}

	for pkg, versions := range st.Releases {
		if !isValidPackage(pkg) {
			return fmt.Errorf("invalid release package")
		}
		if versions == nil {
			return fmt.Errorf("invalid release versions")
		}
		for v := range versions {
			if !isValidVersion(v) {
				return fmt.Errorf("invalid release version")
			}
		}
	}

	for id, adv := range st.Advisories {
		if adv == nil || adv.AdvisoryID != id {
			return fmt.Errorf("invalid advisory")
		}
		if err := validateAdvisory(adv); err != nil {
			return err
		}
	}

	for depID, scan := range st.Scans {
		if !depIDs[depID] || scan == nil {
			return fmt.Errorf("invalid scan deployment")
		}
		for pkg, ver := range scan.Packages {
			if !isValidPackage(pkg) || !isValidVersion(ver) || !isReleaseKnown(st, pkg, ver) {
				return fmt.Errorf("invalid scan package")
			}
		}
	}

	for depID, changes := range st.Changes {
		if !depIDs[depID] {
			return fmt.Errorf("invalid change deployment")
		}
		prevDay := -1
		prevSeq := -1
		for _, ch := range changes {
			if ch.Day < 0 {
				return fmt.Errorf("invalid change day")
			}
			if ch.Day < prevDay || (ch.Day == prevDay && ch.Seq <= prevSeq) {
				return fmt.Errorf("unsorted changes")
			}
			if ch.Criticality == nil && ch.Windows == nil {
				return fmt.Errorf("empty change")
			}
			if ch.Criticality != nil && (*ch.Criticality < 1 || *ch.Criticality > 5) {
				return fmt.Errorf("invalid change criticality")
			}
			if ch.Windows != nil {
				if err := validateWindows(ch.Windows); err != nil {
					return fmt.Errorf("invalid change windows")
				}
			}
			prevDay = ch.Day
			prevSeq = ch.Seq
		}
	}

	for key, exp := range st.OpenExposures {
		if exp == nil {
			return fmt.Errorf("invalid open exposure")
		}
		if key != exposureKey(exp.DeploymentID, exp.AdvisoryID) {
			return fmt.Errorf("invalid exposure key")
		}
		if !depIDs[exp.DeploymentID] || st.Advisories[exp.AdvisoryID] == nil || !isValidPackage(exp.Package) || !isValidVersion(exp.Version) {
			return fmt.Errorf("invalid open exposure reference")
		}
		if exp.OpenedDay < 0 || exp.FixBy < exp.OpenedDay {
			return fmt.Errorf("invalid exposure timing")
		}
		if exp.HistoryIndex < 0 || exp.HistoryIndex >= len(st.ExposureHistory) {
			return fmt.Errorf("invalid exposure history index")
		}
	}
	for _, item := range st.ExposureHistory {
		if !depIDs[item.DeploymentID] || st.Advisories[item.AdvisoryID] == nil || !isValidPackage(item.Package) || !isValidVersion(item.Version) {
			return fmt.Errorf("invalid exposure history")
		}
		if item.OpenedDay < 0 || item.FixBy < item.OpenedDay {
			return fmt.Errorf("invalid exposure history timing")
		}
		if item.ClosedDay != nil && *item.ClosedDay < item.OpenedDay {
			return fmt.Errorf("invalid exposure close day")
		}
	}

	for day, plan := range st.Plans {
		if plan == nil || plan.Day != day || plan.Day < 0 || plan.Slots < 0 || plan.Slots > 1000 {
			return fmt.Errorf("invalid plan")
		}
		for _, up := range plan.Upgrades {
			if !depIDs[up.DeploymentID] || !isValidPackage(up.Package) || !isValidVersion(up.Version) || !isReleaseKnown(st, up.Package, up.Version) {
				return fmt.Errorf("invalid plan upgrade")
			}
		}
	}

	for caller, keys := range st.Idempotency {
		if caller == "" || keys == nil {
			return fmt.Errorf("invalid idempotency caller")
		}
		for key, rec := range keys {
			if key == "" || len(key) > 200 || rec == nil || rec.Path == "" || rec.Status < 100 || len(rec.BodyCanonical) == 0 {
				return fmt.Errorf("invalid idempotency record")
			}
			if len(rec.Body) == 0 {
				return fmt.Errorf("invalid idempotency body")
			}
		}
	}

	return nil
}

func (s *Service) saveLocked() error {
	doc := PersistedDocument{Format: exportFormatVersion, State: s.state}
	payload, err := json.Marshal(doc)
	if err != nil {
		return err
	}

	dir := filepath.Dir(s.statePath)
	tmp, err := os.CreateTemp(dir, "state-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpPath, s.statePath); err != nil {
		return err
	}
	removeTmp = false

	dirFile, err := os.Open(dir)
	if err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}

	return nil
}

func (s *Service) writeJSON(w http.ResponseWriter, status int, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	s.writeRawJSON(w, status, b)
}

func (s *Service) writeRawJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *Service) writeError(w http.ResponseWriter, status int, code, message string) {
	env := errorEnvelope{}
	env.Error.Code = code
	env.Error.Message = message
	s.writeJSON(w, status, env)
}

func (s *Service) writeValidationFailed(w http.ResponseWriter, message string) {
	s.writeError(w, http.StatusUnprocessableEntity, "validation_failed", message)
}

func (s *Service) writeInternalError(w http.ResponseWriter) {
	s.writeError(w, http.StatusInternalServerError, "internal_error", "internal error")
}

func readBodyAndDecodeStrict(r *http.Request, target any) ([]byte, string, error) {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(body) > maxBodyBytes {
		return nil, "", fmt.Errorf("body too large")
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, "", fmt.Errorf("empty body")
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return nil, "", err
	}
	if err := ensureEOF(dec); err != nil {
		return nil, "", err
	}

	var normalized any
	if err := json.Unmarshal(body, &normalized); err != nil {
		return nil, "", err
	}
	canon, err := json.Marshal(normalized)
	if err != nil {
		return nil, "", err
	}
	return body, string(canon), nil
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected trailing data")
		}
		return err
	}
	return nil
}

func parseBearerToken(r *http.Request) (string, bool) {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return "", false
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		return "", false
	}
	token := strings.TrimSpace(strings.TrimPrefix(auth, prefix))
	if token == "" {
		return "", false
	}
	return token, true
}

func (s *Service) authenticateLocked(r *http.Request) (Principal, bool) {
	token, ok := parseBearerToken(r)
	if !ok {
		return Principal{}, false
	}
	if token == s.state.FeedToken {
		return Principal{Kind: "feed"}, true
	}
	if token == s.state.ScannerToken {
		return Principal{Kind: "scanner"}, true
	}
	if token == s.state.OpsToken {
		return Principal{Kind: "ops"}, true
	}
	for _, team := range s.state.Teams {
		if token == team.Token {
			return Principal{Kind: "team", TeamID: team.TeamID}, true
		}
	}
	return Principal{}, false
}

func hasPermission(pr Principal, allowed ...string) bool {
	for _, a := range allowed {
		if pr.Kind == a {
			return true
		}
	}
	return false
}

func requireIdempotencyKey(r *http.Request) (string, error) {
	key := r.Header.Get("Idempotency-Key")
	if len(key) < 1 || len(key) > 200 {
		return "", fmt.Errorf("invalid idempotency key")
	}
	return key, nil
}

func (s *Service) getIdempotencyRecordLocked(callerID, key string) *IdempotencyRecord {
	byCaller := s.state.Idempotency[callerID]
	if byCaller == nil {
		return nil
	}
	return byCaller[key]
}

func (s *Service) storeIdempotencyLocked(callerID, key, path, canon string, status int, body []byte) {
	if s.state.Idempotency[callerID] == nil {
		s.state.Idempotency[callerID] = map[string]*IdempotencyRecord{}
	}
	copied := make([]byte, len(body))
	copy(copied, body)
	s.state.Idempotency[callerID][key] = &IdempotencyRecord{
		Path:          path,
		BodyCanonical: canon,
		Status:        status,
		Body:          copied,
	}
}

func (s *Service) respondReplay(w http.ResponseWriter, rec *IdempotencyRecord) {
	s.writeRawJSON(w, rec.Status, rec.Body)
}

func (s *Service) handleReset(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var req ResetRequest
	_, _, err := readBodyAndDecodeStrict(r, &req)
	if err != nil {
		s.writeValidationFailed(w, "invalid body")
		return
	}
	if err := validateResetRequest(req); err != nil {
		s.writeValidationFailed(w, err.Error())
		return
	}

	next := newEmptyState()
	next.ResetBase = ResetState{
		Teams:        cloneResetTeams(req.Teams),
		Deployments:  cloneResetDeployments(req.Deployments),
		FeedToken:    req.FeedToken,
		ScannerToken: req.ScannerToken,
		OpsToken:     req.OpsToken,
	}
	next.FeedToken = req.FeedToken
	next.ScannerToken = req.ScannerToken
	next.OpsToken = req.OpsToken
	next.TokenHistory[req.FeedToken] = true
	next.TokenHistory[req.ScannerToken] = true
	next.TokenHistory[req.OpsToken] = true
	for _, team := range req.Teams {
		next.Teams[team.TeamID] = &TeamRecord{TeamID: team.TeamID, Token: team.Token}
		next.TokenHistory[team.Token] = true
	}
	for _, dep := range req.Deployments {
		windows := cloneIntSlice(dep.Windows)
		sort.Ints(windows)
		next.Deployments[dep.DeploymentID] = &DeploymentRecord{
			DeploymentID:    dep.DeploymentID,
			TeamID:          dep.TeamID,
			BaseCriticality: dep.Criticality,
			BaseWindows:     windows,
		}
		next.Scans[dep.DeploymentID] = &ScanState{Packages: map[string]string{}}
	}
	next.HighestAcceptedDay = 0

	s.state = next
	if err := s.saveLocked(); err != nil {
		s.writeInternalError(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validateResetRequest(req ResetRequest) error {
	if req.Teams == nil || req.Deployments == nil {
		return fmt.Errorf("missing fields")
	}
	if req.FeedToken == "" || req.ScannerToken == "" || req.OpsToken == "" {
		return fmt.Errorf("missing tokens")
	}
	tokens := map[string]bool{}
	addToken := func(token string) error {
		if token == "" {
			return fmt.Errorf("token must be non-empty")
		}
		if tokens[token] {
			return fmt.Errorf("duplicate token")
		}
		tokens[token] = true
		return nil
	}
	if err := addToken(req.FeedToken); err != nil {
		return err
	}
	if err := addToken(req.ScannerToken); err != nil {
		return err
	}
	if err := addToken(req.OpsToken); err != nil {
		return err
	}
	teamIDs := map[string]bool{}
	for _, team := range req.Teams {
		if !isValidID(team.TeamID) {
			return fmt.Errorf("invalid team id")
		}
		if teamIDs[team.TeamID] {
			return fmt.Errorf("duplicate team id")
		}
		teamIDs[team.TeamID] = true
		if err := addToken(team.Token); err != nil {
			return err
		}
	}
	depIDs := map[string]bool{}
	for _, dep := range req.Deployments {
		if !isValidID(dep.DeploymentID) || !isValidID(dep.TeamID) {
			return fmt.Errorf("invalid deployment id/team id")
		}
		if depIDs[dep.DeploymentID] {
			return fmt.Errorf("duplicate deployment id")
		}
		depIDs[dep.DeploymentID] = true
		if !teamIDs[dep.TeamID] {
			return fmt.Errorf("deployment references unknown team")
		}
		if dep.Criticality < 1 || dep.Criticality > 5 {
			return fmt.Errorf("invalid criticality")
		}
		if err := validateWindows(dep.Windows); err != nil {
			return err
		}
	}
	return nil
}

func cloneResetTeams(in []ResetTeam) []ResetTeam {
	out := make([]ResetTeam, len(in))
	copy(out, in)
	return out
}

func cloneResetDeployments(in []ResetDeployment) []ResetDeployment {
	out := make([]ResetDeployment, len(in))
	for i, dep := range in {
		out[i] = dep
		out[i].Windows = cloneIntSlice(dep.Windows)
	}
	return out
}

func cloneIntSlice(in []int) []int {
	if in == nil {
		return nil
	}
	out := make([]int, len(in))
	copy(out, in)
	return out
}

func (s *Service) handleExport(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	doc := PersistedDocument{Format: exportFormatVersion, State: s.state}
	s.writeJSON(w, http.StatusOK, doc)
}

func (s *Service) handleImport(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var doc PersistedDocument
	_, _, err := readBodyAndDecodeStrict(r, &doc)
	if err != nil {
		s.writeValidationFailed(w, "invalid body")
		return
	}
	if doc.Format != exportFormatVersion || doc.State == nil {
		s.writeValidationFailed(w, "invalid import format")
		return
	}
	if err := validateImportedState(doc.State); err != nil {
		s.writeValidationFailed(w, "invalid import content")
		return
	}
	normalizeState(doc.State)
	s.state = doc.State
	if err := s.saveLocked(); err != nil {
		s.writeInternalError(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleReleases(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	principal, ok := s.authenticateLocked(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "unauthenticated", "unauthenticated")
		return
	}
	if !hasPermission(principal, "feed") {
		s.writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}

	var req ReleaseRequest
	_, canon, err := readBodyAndDecodeStrict(r, &req)
	if err != nil {
		s.writeValidationFailed(w, "invalid body")
		return
	}
	day, err := validateReleaseRequest(req)
	if err != nil {
		s.writeValidationFailed(w, err.Error())
		return
	}

	key, err := requireIdempotencyKey(r)
	if err != nil {
		s.writeValidationFailed(w, err.Error())
		return
	}
	caller := principal.CallerID()
	if rec := s.getIdempotencyRecordLocked(caller, key); rec != nil {
		if rec.Path != r.URL.Path || rec.BodyCanonical != canon {
			s.writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused with different request")
			return
		}
		s.respondReplay(w, rec)
		return
	}

	if day < s.state.HighestAcceptedDay {
		resp := errorBody("stale_time", "stale time")
		body := mustMarshal(resp)
		s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
		if err := s.saveLocked(); err != nil {
			s.writeInternalError(w)
			return
		}
		s.writeRawJSON(w, http.StatusConflict, body)
		return
	}

	if isReleaseKnown(s.state, req.Package, req.Version) {
		resp := errorBody("already_released", "release already exists")
		body := mustMarshal(resp)
		s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
		if err := s.saveLocked(); err != nil {
			s.writeInternalError(w)
			return
		}
		s.writeRawJSON(w, http.StatusConflict, body)
		return
	}

	if s.state.Releases[req.Package] == nil {
		s.state.Releases[req.Package] = map[string]bool{}
	}
	s.state.Releases[req.Package][req.Version] = true
	s.state.ReleaseEvents = append(s.state.ReleaseEvents, ReleaseEvent{Package: req.Package, Version: req.Version, Day: day})
	raiseHighestDay(s.state, day, http.StatusCreated)

	response := map[string]any{"release": map[string]any{
		"package": req.Package,
		"version": req.Version,
		"day":     day,
	}}
	body := mustMarshal(response)
	s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusCreated, body)
	if err := s.saveLocked(); err != nil {
		s.writeInternalError(w)
		return
	}
	s.writeRawJSON(w, http.StatusCreated, body)
}

func validateReleaseRequest(req ReleaseRequest) (int, error) {
	if !isValidPackage(req.Package) {
		return 0, fmt.Errorf("invalid package")
	}
	if !isValidVersion(req.Version) {
		return 0, fmt.Errorf("invalid version")
	}
	if req.Day == nil || *req.Day < 0 {
		return 0, fmt.Errorf("invalid day")
	}
	return *req.Day, nil
}

func (s *Service) handleAdvisories(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	principal, ok := s.authenticateLocked(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "unauthenticated", "unauthenticated")
		return
	}
	if !hasPermission(principal, "feed") {
		s.writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}

	var req AdvisoryRequest
	_, canon, err := readBodyAndDecodeStrict(r, &req)
	if err != nil {
		s.writeValidationFailed(w, "invalid body")
		return
	}
	day, err := validateAdvisoryRequest(req)
	if err != nil {
		s.writeValidationFailed(w, err.Error())
		return
	}

	key, err := requireIdempotencyKey(r)
	if err != nil {
		s.writeValidationFailed(w, err.Error())
		return
	}
	caller := principal.CallerID()
	if rec := s.getIdempotencyRecordLocked(caller, key); rec != nil {
		if rec.Path != r.URL.Path || rec.BodyCanonical != canon {
			s.writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused with different request")
			return
		}
		s.respondReplay(w, rec)
		return
	}

	if day < s.state.HighestAcceptedDay {
		resp := errorBody("stale_time", "stale time")
		body := mustMarshal(resp)
		s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
		if err := s.saveLocked(); err != nil {
			s.writeInternalError(w)
			return
		}
		s.writeRawJSON(w, http.StatusConflict, body)
		return
	}

	if _, exists := s.state.Advisories[req.AdvisoryID]; exists {
		resp := errorBody("already_exists", "advisory already exists")
		body := mustMarshal(resp)
		s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
		if err := s.saveLocked(); err != nil {
			s.writeInternalError(w)
			return
		}
		s.writeRawJSON(w, http.StatusConflict, body)
		return
	}

	advisory := &Advisory{
		AdvisoryID:   req.AdvisoryID,
		Package:      req.Package,
		Ranges:       cloneRanges(req.Ranges),
		Severity:     *req.Severity,
		Likelihood:   *req.Likelihood,
		PublishedDay: day,
		ExploitedDay: nil,
	}
	s.state.Advisories[advisory.AdvisoryID] = advisory
	s.state.AdvisoryEvents = append(s.state.AdvisoryEvents, AdvisoryEvent{Advisory: *advisory})
	s.openExposureByAdvisoryPublicationLocked(advisory, day)
	raiseHighestDay(s.state, day, http.StatusCreated)

	response := map[string]any{"advisory": advisoryToResponse(advisory)}
	body := mustMarshal(response)
	s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusCreated, body)
	if err := s.saveLocked(); err != nil {
		s.writeInternalError(w)
		return
	}
	s.writeRawJSON(w, http.StatusCreated, body)
}

func cloneRanges(in []RangeSpec) []RangeSpec {
	out := make([]RangeSpec, len(in))
	for i, rg := range in {
		out[i] = RangeSpec{
			Introduced: cloneStringPtr(rg.Introduced),
			Fixed:      cloneStringPtr(rg.Fixed),
		}
	}
	return out
}

func cloneStringPtr(in *string) *string {
	if in == nil {
		return nil
	}
	v := *in
	return &v
}

func validateAdvisoryRequest(req AdvisoryRequest) (int, error) {
	if !isValidID(req.AdvisoryID) {
		return 0, fmt.Errorf("invalid advisory id")
	}
	if !isValidPackage(req.Package) {
		return 0, fmt.Errorf("invalid package")
	}
	if len(req.Ranges) < 1 || len(req.Ranges) > 10 {
		return 0, fmt.Errorf("invalid ranges")
	}
	for _, rg := range req.Ranges {
		if err := validateRange(rg); err != nil {
			return 0, err
		}
	}
	if req.Severity == nil || *req.Severity < 0 || *req.Severity > 100 {
		return 0, fmt.Errorf("invalid severity")
	}
	if req.Likelihood == nil || *req.Likelihood < 0 || *req.Likelihood > 1000 {
		return 0, fmt.Errorf("invalid likelihood")
	}
	if req.Day == nil || *req.Day < 0 {
		return 0, fmt.Errorf("invalid day")
	}
	return *req.Day, nil
}

func validateRange(rg RangeSpec) error {
	if rg.Introduced != nil {
		if !isValidVersion(*rg.Introduced) {
			return fmt.Errorf("invalid introduced version")
		}
	}
	if rg.Fixed != nil {
		if !isValidVersion(*rg.Fixed) {
			return fmt.Errorf("invalid fixed version")
		}
	}
	if rg.Introduced != nil && rg.Fixed != nil {
		if compareVersions(*rg.Introduced, *rg.Fixed) >= 0 {
			return fmt.Errorf("invalid range")
		}
	}
	return nil
}

func validateAdvisory(ad *Advisory) error {
	if !isValidID(ad.AdvisoryID) || !isValidPackage(ad.Package) || ad.PublishedDay < 0 {
		return fmt.Errorf("invalid advisory")
	}
	if ad.Severity < 0 || ad.Severity > 100 || ad.Likelihood < 0 || ad.Likelihood > 1000 {
		return fmt.Errorf("invalid advisory bounds")
	}
	if len(ad.Ranges) < 1 || len(ad.Ranges) > 10 {
		return fmt.Errorf("invalid advisory ranges")
	}
	for _, rg := range ad.Ranges {
		if err := validateRange(rg); err != nil {
			return err
		}
	}
	if ad.ExploitedDay != nil && *ad.ExploitedDay < ad.PublishedDay {
		return fmt.Errorf("invalid exploited day")
	}
	return nil
}

func (s *Service) handleExploited(w http.ResponseWriter, r *http.Request, advisoryID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	principal, ok := s.authenticateLocked(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "unauthenticated", "unauthenticated")
		return
	}
	if !hasPermission(principal, "feed") {
		s.writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}

	if !isValidID(advisoryID) {
		s.writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	advisory := s.state.Advisories[advisoryID]
	if advisory == nil {
		s.writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}

	var req ExploitedRequest
	_, canon, err := readBodyAndDecodeStrict(r, &req)
	if err != nil {
		s.writeValidationFailed(w, "invalid body")
		return
	}
	if req.Day == nil || *req.Day < 0 {
		s.writeValidationFailed(w, "invalid day")
		return
	}
	day := *req.Day

	key, err := requireIdempotencyKey(r)
	if err != nil {
		s.writeValidationFailed(w, err.Error())
		return
	}
	caller := principal.CallerID()
	if rec := s.getIdempotencyRecordLocked(caller, key); rec != nil {
		if rec.Path != r.URL.Path || rec.BodyCanonical != canon {
			s.writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused with different request")
			return
		}
		s.respondReplay(w, rec)
		return
	}

	if day < s.state.HighestAcceptedDay {
		resp := errorBody("stale_time", "stale time")
		body := mustMarshal(resp)
		s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
		if err := s.saveLocked(); err != nil {
			s.writeInternalError(w)
			return
		}
		s.writeRawJSON(w, http.StatusConflict, body)
		return
	}
	if advisory.ExploitedDay != nil {
		resp := errorBody("already_exploited", "advisory already exploited")
		body := mustMarshal(resp)
		s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
		if err := s.saveLocked(); err != nil {
			s.writeInternalError(w)
			return
		}
		s.writeRawJSON(w, http.StatusConflict, body)
		return
	}

	advisory.ExploitedDay = &day
	s.state.ExploitedEvents = append(s.state.ExploitedEvents, ExploitedEvent{AdvisoryID: advisoryID, Day: day})
	raiseHighestDay(s.state, day, http.StatusOK)

	response := map[string]any{"advisory": advisoryToResponse(advisory)}
	body := mustMarshal(response)
	s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusOK, body)
	if err := s.saveLocked(); err != nil {
		s.writeInternalError(w)
		return
	}
	s.writeRawJSON(w, http.StatusOK, body)
}

func advisoryToResponse(ad *Advisory) map[string]any {
	return map[string]any{
		"advisory_id":   ad.AdvisoryID,
		"package":       ad.Package,
		"ranges":        ad.Ranges,
		"severity":      ad.Severity,
		"likelihood":    ad.Likelihood,
		"published_day": ad.PublishedDay,
		"exploited_day": ad.ExploitedDay,
	}
}

func (s *Service) handleGetAdvisory(w http.ResponseWriter, r *http.Request, advisoryID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	principal, ok := s.authenticateLocked(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "unauthenticated", "unauthenticated")
		return
	}
	if !hasPermission(principal, "ops") {
		s.writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}
	if !isValidID(advisoryID) {
		s.writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	ad := s.state.Advisories[advisoryID]
	if ad == nil {
		s.writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"advisory": advisoryToResponse(ad)})
}

func (s *Service) handleScans(w http.ResponseWriter, r *http.Request, deploymentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	principal, ok := s.authenticateLocked(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "unauthenticated", "unauthenticated")
		return
	}
	if !hasPermission(principal, "scanner") {
		s.writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}
	if !isValidID(deploymentID) {
		s.writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	if s.state.Deployments[deploymentID] == nil {
		s.writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}

	var req ScanRequest
	_, canon, err := readBodyAndDecodeStrict(r, &req)
	if err != nil {
		s.writeValidationFailed(w, "invalid body")
		return
	}
	day, err := validateScanRequest(req)
	if err != nil {
		s.writeValidationFailed(w, err.Error())
		return
	}

	key, err := requireIdempotencyKey(r)
	if err != nil {
		s.writeValidationFailed(w, err.Error())
		return
	}
	caller := principal.CallerID()
	if rec := s.getIdempotencyRecordLocked(caller, key); rec != nil {
		if rec.Path != r.URL.Path || rec.BodyCanonical != canon {
			s.writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused with different request")
			return
		}
		s.respondReplay(w, rec)
		return
	}

	if day < s.state.HighestAcceptedDay {
		resp := errorBody("stale_time", "stale time")
		body := mustMarshal(resp)
		s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
		if err := s.saveLocked(); err != nil {
			s.writeInternalError(w)
			return
		}
		s.writeRawJSON(w, http.StatusConflict, body)
		return
	}

	for _, item := range req.Packages {
		if !isReleaseKnown(s.state, item.Package, item.Version) {
			resp := errorBody("unknown_release", "unknown release")
			body := mustMarshal(resp)
			s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
			if err := s.saveLocked(); err != nil {
				s.writeInternalError(w)
				return
			}
			s.writeRawJSON(w, http.StatusConflict, body)
			return
		}
	}

	scan := &ScanState{Packages: map[string]string{}, LastScanDay: &day}
	for _, item := range req.Packages {
		scan.Packages[item.Package] = item.Version
	}
	s.state.Scans[deploymentID] = scan
	s.state.ScanEvents = append(s.state.ScanEvents, ScanEvent{
		DeploymentID: deploymentID,
		Day:          day,
		Packages:     clonePackagesSlice(req.Packages),
	})
	s.recomputeDeploymentExposuresOnScanLocked(deploymentID, day)
	raiseHighestDay(s.state, day, http.StatusOK)

	resp := map[string]any{"deployment": s.deploymentViewLocked(deploymentID)}
	body := mustMarshal(resp)
	s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusOK, body)
	if err := s.saveLocked(); err != nil {
		s.writeInternalError(w)
		return
	}
	s.writeRawJSON(w, http.StatusOK, body)
}

func clonePackagesSlice(in []PackageVersion) []PackageVersion {
	out := make([]PackageVersion, len(in))
	copy(out, in)
	return out
}

func validateScanRequest(req ScanRequest) (int, error) {
	if req.Day == nil || *req.Day < 0 {
		return 0, fmt.Errorf("invalid day")
	}
	seen := map[string]bool{}
	for _, item := range req.Packages {
		if !isValidPackage(item.Package) || !isValidVersion(item.Version) {
			return 0, fmt.Errorf("invalid package version")
		}
		if seen[item.Package] {
			return 0, fmt.Errorf("duplicate package")
		}
		seen[item.Package] = true
	}
	return *req.Day, nil
}

func (s *Service) handleGetDeployment(w http.ResponseWriter, r *http.Request, deploymentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	principal, ok := s.authenticateLocked(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "unauthenticated", "unauthenticated")
		return
	}
	if !hasPermission(principal, "ops", "team") {
		s.writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}

	if !isValidID(deploymentID) {
		s.writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	dep := s.state.Deployments[deploymentID]
	if dep == nil {
		s.writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	if principal.Kind == "team" && dep.TeamID != principal.TeamID {
		s.writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}

	s.writeJSON(w, http.StatusOK, map[string]any{"deployment": s.deploymentViewLocked(deploymentID)})
}

func (s *Service) deploymentViewLocked(deploymentID string) map[string]any {
	dep := s.state.Deployments[deploymentID]
	criticality, windows := s.effectiveDeploymentAtDayLocked(deploymentID, s.state.HighestAcceptedDay)
	windowsCopy := cloneIntSlice(windows)
	sort.Ints(windowsCopy)

	scan := s.state.Scans[deploymentID]
	packages := make([]PackageVersion, 0)
	lastScan := any(nil)
	if scan != nil {
		pkgs := sortedPackageVersions(scan.Packages)
		packages = append(packages, pkgs...)
		if scan.LastScanDay != nil {
			lastScan = *scan.LastScanDay
		}
	}

	return map[string]any{
		"deployment_id": dep.DeploymentID,
		"team_id":       dep.TeamID,
		"criticality":   criticality,
		"windows":       windowsCopy,
		"packages":      packages,
		"last_scan_day": lastScan,
	}
}

func sortedPackageVersions(packages map[string]string) []PackageVersion {
	keys := make([]string, 0, len(packages))
	for pkg := range packages {
		keys = append(keys, pkg)
	}
	sort.Strings(keys)
	out := make([]PackageVersion, 0, len(keys))
	for _, pkg := range keys {
		out = append(out, PackageVersion{Package: pkg, Version: packages[pkg]})
	}
	return out
}

func (s *Service) handleChanges(w http.ResponseWriter, r *http.Request, deploymentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	principal, ok := s.authenticateLocked(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "unauthenticated", "unauthenticated")
		return
	}
	if !hasPermission(principal, "ops") {
		s.writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}
	if !isValidID(deploymentID) {
		s.writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	if s.state.Deployments[deploymentID] == nil {
		s.writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}

	var req ChangeRequest
	_, canon, err := readBodyAndDecodeStrict(r, &req)
	if err != nil {
		s.writeValidationFailed(w, "invalid body")
		return
	}
	day, crit, windows, err := validateChangeRequest(req)
	if err != nil {
		s.writeValidationFailed(w, err.Error())
		return
	}

	key, err := requireIdempotencyKey(r)
	if err != nil {
		s.writeValidationFailed(w, err.Error())
		return
	}
	caller := principal.CallerID()
	if rec := s.getIdempotencyRecordLocked(caller, key); rec != nil {
		if rec.Path != r.URL.Path || rec.BodyCanonical != canon {
			s.writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused with different request")
			return
		}
		s.respondReplay(w, rec)
		return
	}

	if day < s.state.HighestAcceptedDay {
		resp := errorBody("stale_time", "stale time")
		body := mustMarshal(resp)
		s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
		if err := s.saveLocked(); err != nil {
			s.writeInternalError(w)
			return
		}
		s.writeRawJSON(w, http.StatusConflict, body)
		return
	}

	s.state.NextChangeSeq++
	entry := DeploymentChange{Day: day, Criticality: crit, Windows: windows, Seq: s.state.NextChangeSeq}
	s.state.Changes[deploymentID] = append(s.state.Changes[deploymentID], entry)
	s.state.ChangeEvents = append(s.state.ChangeEvents, ChangeEvent{DeploymentID: deploymentID, Day: day, Criticality: cloneIntPtr(crit), Windows: cloneIntSlice(windows)})
	raiseHighestDay(s.state, day, http.StatusOK)

	resp := map[string]any{"deployment": s.deploymentViewLocked(deploymentID)}
	body := mustMarshal(resp)
	s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusOK, body)
	if err := s.saveLocked(); err != nil {
		s.writeInternalError(w)
		return
	}
	s.writeRawJSON(w, http.StatusOK, body)
}

func cloneIntPtr(in *int) *int {
	if in == nil {
		return nil
	}
	v := *in
	return &v
}

func validateChangeRequest(req ChangeRequest) (int, *int, []int, error) {
	if req.Day == nil || *req.Day < 0 {
		return 0, nil, nil, fmt.Errorf("invalid day")
	}
	if req.Criticality == nil && req.Windows == nil {
		return 0, nil, nil, fmt.Errorf("at least one field required")
	}
	var crit *int
	if req.Criticality != nil {
		if *req.Criticality < 1 || *req.Criticality > 5 {
			return 0, nil, nil, fmt.Errorf("invalid criticality")
		}
		crit = cloneIntPtr(req.Criticality)
	}
	var windows []int
	if req.Windows != nil {
		if err := validateWindows(req.Windows); err != nil {
			return 0, nil, nil, err
		}
		windows = cloneIntSlice(req.Windows)
		sort.Ints(windows)
	}
	return *req.Day, crit, windows, nil
}

func (s *Service) handleTokens(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	principal, ok := s.authenticateLocked(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "unauthenticated", "unauthenticated")
		return
	}
	if !hasPermission(principal, "ops") {
		s.writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}

	var req TokensRequest
	_, canon, err := readBodyAndDecodeStrict(r, &req)
	if err != nil {
		s.writeValidationFailed(w, "invalid body")
		return
	}
	targetKind, targetTeamID, day, err := validateTokensRequest(req)
	if err != nil {
		s.writeValidationFailed(w, err.Error())
		return
	}

	key, err := requireIdempotencyKey(r)
	if err != nil {
		s.writeValidationFailed(w, err.Error())
		return
	}
	caller := principal.CallerID()
	if rec := s.getIdempotencyRecordLocked(caller, key); rec != nil {
		if rec.Path != r.URL.Path || rec.BodyCanonical != canon {
			s.writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused with different request")
			return
		}
		s.respondReplay(w, rec)
		return
	}

	if day < s.state.HighestAcceptedDay {
		resp := errorBody("stale_time", "stale time")
		body := mustMarshal(resp)
		s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
		if err := s.saveLocked(); err != nil {
			s.writeInternalError(w)
			return
		}
		s.writeRawJSON(w, http.StatusConflict, body)
		return
	}

	if targetKind == "team" {
		if _, ok := s.state.Teams[targetTeamID]; !ok {
			resp := errorBody("not_found", "not found")
			body := mustMarshal(resp)
			s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusNotFound, body)
			if err := s.saveLocked(); err != nil {
				s.writeInternalError(w)
				return
			}
			s.writeRawJSON(w, http.StatusNotFound, body)
			return
		}
	}
	if s.state.TokenHistory[req.Token] {
		resp := errorBody("token_taken", "token already taken")
		body := mustMarshal(resp)
		s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
		if err := s.saveLocked(); err != nil {
			s.writeInternalError(w)
			return
		}
		s.writeRawJSON(w, http.StatusConflict, body)
		return
	}

	s.rotateTokenLocked(targetKind, targetTeamID, req.Token)
	s.state.TokenHistory[req.Token] = true
	s.state.TokenEvents = append(s.state.TokenEvents, TokenEvent{Target: tokenTargetString(targetKind, targetTeamID), Day: day})
	raiseHighestDay(s.state, day, http.StatusOK)

	respToken := map[string]any{"day": day}
	if targetKind == "team" {
		respToken["team_id"] = targetTeamID
	} else {
		respToken["role"] = targetKind
	}
	resp := map[string]any{"token": respToken}
	body := mustMarshal(resp)
	s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusOK, body)
	if err := s.saveLocked(); err != nil {
		s.writeInternalError(w)
		return
	}
	s.writeRawJSON(w, http.StatusOK, body)
}

func tokenTargetString(kind, teamID string) string {
	if kind == "team" {
		return "team:" + teamID
	}
	return kind
}

func (s *Service) rotateTokenLocked(kind, teamID, newToken string) {
	switch kind {
	case "feed":
		s.state.FeedToken = newToken
	case "scanner":
		s.state.ScannerToken = newToken
	case "team":
		s.state.Teams[teamID].Token = newToken
	}
}

func validateTokensRequest(req TokensRequest) (targetKind, teamID string, day int, err error) {
	if req.Day == nil || *req.Day < 0 {
		return "", "", 0, fmt.Errorf("invalid day")
	}
	if req.Token == "" {
		return "", "", 0, fmt.Errorf("invalid token")
	}
	selectors := 0
	targetKind = ""
	teamID = ""

	if req.TeamID != nil {
		selectors++
		if !isValidID(*req.TeamID) {
			return "", "", 0, fmt.Errorf("invalid team id")
		}
		targetKind = "team"
		teamID = *req.TeamID
	}
	if req.Role != nil {
		selectors++
		if *req.Role != "feed" && *req.Role != "scanner" {
			return "", "", 0, fmt.Errorf("invalid role")
		}
		targetKind = *req.Role
	}
	if req.Feed != nil {
		selectors++
		if !*req.Feed {
			return "", "", 0, fmt.Errorf("invalid feed selector")
		}
		targetKind = "feed"
	}
	if req.Scanner != nil {
		selectors++
		if !*req.Scanner {
			return "", "", 0, fmt.Errorf("invalid scanner selector")
		}
		targetKind = "scanner"
	}
	if selectors != 1 {
		return "", "", 0, fmt.Errorf("exactly one selector required")
	}

	return targetKind, teamID, *req.Day, nil
}

func (s *Service) handleExposures(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	principal, ok := s.authenticateLocked(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "unauthenticated", "unauthenticated")
		return
	}
	if !hasPermission(principal, "ops", "team") {
		s.writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}

	query := r.URL.Query()
	limit := 100
	if raw := query.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 500 {
			s.writeValidationFailed(w, "invalid limit")
			return
		}
		limit = parsed
	}

	filterDeployment := ""
	if raw := query.Get("deployment_id"); raw != "" {
		if !isValidID(raw) {
			s.writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		dep := s.state.Deployments[raw]
		if dep == nil {
			s.writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		if principal.Kind == "team" && dep.TeamID != principal.TeamID {
			s.writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		filterDeployment = raw
	}

	afterDep := ""
	afterAdv := ""
	if raw := query.Get("after"); raw != "" {
		parts := strings.Split(raw, "/")
		if len(parts) != 2 || !isValidID(parts[0]) || !isValidID(parts[1]) {
			s.writeValidationFailed(w, "invalid after")
			return
		}
		afterDep = parts[0]
		afterAdv = parts[1]
	}

	items := make([]*OpenExposure, 0, len(s.state.OpenExposures))
	for _, exp := range s.state.OpenExposures {
		dep := s.state.Deployments[exp.DeploymentID]
		if dep == nil {
			continue
		}
		if principal.Kind == "team" && dep.TeamID != principal.TeamID {
			continue
		}
		if filterDeployment != "" && exp.DeploymentID != filterDeployment {
			continue
		}
		items = append(items, exp)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].DeploymentID != items[j].DeploymentID {
			return items[i].DeploymentID < items[j].DeploymentID
		}
		return items[i].AdvisoryID < items[j].AdvisoryID
	})

	start := 0
	if afterDep != "" {
		for i, exp := range items {
			if exp.DeploymentID > afterDep || (exp.DeploymentID == afterDep && exp.AdvisoryID > afterAdv) {
				start = i
				break
			}
			start = len(items)
		}
	}

	selected := items[start:]
	hasMore := false
	if len(selected) > limit {
		hasMore = true
		selected = selected[:limit]
	}

	result := make([]map[string]any, 0, len(selected))
	for _, exp := range selected {
		ad := s.state.Advisories[exp.AdvisoryID]
		exploited := ad != nil && ad.ExploitedDay != nil
		overdue := s.state.HighestAcceptedDay > exp.FixBy
		result = append(result, map[string]any{
			"deployment_id": exp.DeploymentID,
			"advisory_id":   exp.AdvisoryID,
			"package":       exp.Package,
			"version":       exp.Version,
			"opened_day":    exp.OpenedDay,
			"fix_by":        exp.FixBy,
			"exploited":     exploited,
			"overdue":       overdue,
		})
	}

	s.writeJSON(w, http.StatusOK, map[string]any{"exposures": result, "has_more": hasMore})
}

func (s *Service) handlePlans(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	principal, ok := s.authenticateLocked(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "unauthenticated", "unauthenticated")
		return
	}
	if !hasPermission(principal, "ops") {
		s.writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}

	var req PlansRequest
	_, canon, err := readBodyAndDecodeStrict(r, &req)
	if err != nil {
		s.writeValidationFailed(w, "invalid body")
		return
	}
	if req.Day == nil || *req.Day < 0 {
		s.writeValidationFailed(w, "invalid day")
		return
	}
	if req.Slots == nil || *req.Slots < 0 || *req.Slots > 1000 {
		s.writeValidationFailed(w, "invalid slots")
		return
	}
	day := *req.Day
	slots := *req.Slots

	key, err := requireIdempotencyKey(r)
	if err != nil {
		s.writeValidationFailed(w, err.Error())
		return
	}
	caller := principal.CallerID()
	if rec := s.getIdempotencyRecordLocked(caller, key); rec != nil {
		if rec.Path != r.URL.Path || rec.BodyCanonical != canon {
			s.writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused with different request")
			return
		}
		s.respondReplay(w, rec)
		return
	}

	if day < s.state.HighestAcceptedDay {
		resp := errorBody("stale_time", "stale time")
		body := mustMarshal(resp)
		s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
		if err := s.saveLocked(); err != nil {
			s.writeInternalError(w)
			return
		}
		s.writeRawJSON(w, http.StatusConflict, body)
		return
	}
	if s.state.Plans[day] != nil {
		resp := errorBody("already_planned", "plan already exists")
		body := mustMarshal(resp)
		s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
		if err := s.saveLocked(); err != nil {
			s.writeInternalError(w)
			return
		}
		s.writeRawJSON(w, http.StatusConflict, body)
		return
	}

	plan := s.buildPlanLocked(day, slots)
	s.state.Plans[day] = plan
	s.state.PlanEvents = append(s.state.PlanEvents, *plan)
	raiseHighestDay(s.state, day, http.StatusCreated)

	resp := map[string]any{"plan": plan}
	body := mustMarshal(resp)
	s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusCreated, body)
	if err := s.saveLocked(); err != nil {
		s.writeInternalError(w)
		return
	}
	s.writeRawJSON(w, http.StatusCreated, body)
}

func (s *Service) buildPlanLocked(day, slots int) *Plan {
	type candidate struct {
		exposure *OpenExposure
		weight   int64
	}
	cands := make([]candidate, 0)
	for _, exp := range s.state.OpenExposures {
		dep := s.state.Deployments[exp.DeploymentID]
		if dep == nil {
			continue
		}
		_, windows := s.effectiveDeploymentAtDayLocked(exp.DeploymentID, day)
		if !dayInWindows(day, windows) {
			continue
		}
		scan := s.state.Scans[exp.DeploymentID]
		if scan == nil {
			continue
		}
		current, ok := scan.Packages[exp.Package]
		if !ok {
			continue
		}
		adv := s.state.Advisories[exp.AdvisoryID]
		if adv == nil {
			continue
		}
		if _, ok := findUpgradeForAdvisory(s.state, adv, exp.Package, current); !ok {
			continue
		}
		cands = append(cands, candidate{exposure: exp, weight: s.exposureWeightLocked(exp, day)})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].weight != cands[j].weight {
			return cands[i].weight > cands[j].weight
		}
		if cands[i].exposure.DeploymentID != cands[j].exposure.DeploymentID {
			return cands[i].exposure.DeploymentID < cands[j].exposure.DeploymentID
		}
		return cands[i].exposure.AdvisoryID < cands[j].exposure.AdvisoryID
	})

	upgrades := make([]Upgrade, 0)
	chosen := map[string]bool{}
	for _, cand := range cands {
		if len(upgrades) >= slots {
			break
		}
		exp := cand.exposure
		depPkg := exp.DeploymentID + "|" + exp.Package
		if chosen[depPkg] {
			continue
		}
		scan := s.state.Scans[exp.DeploymentID]
		if scan == nil {
			continue
		}
		current := scan.Packages[exp.Package]
		adv := s.state.Advisories[exp.AdvisoryID]
		version, ok := findUpgradeForAdvisory(s.state, adv, exp.Package, current)
		if !ok {
			continue
		}
		chosen[depPkg] = true
		upgrades = append(upgrades, Upgrade{DeploymentID: exp.DeploymentID, Package: exp.Package, Version: version})
	}

	return &Plan{Day: day, Slots: slots, Upgrades: upgrades}
}

func findUpgradeForAdvisory(st *State, advisory *Advisory, pkg, currentVersion string) (string, bool) {
	if advisory == nil {
		return "", false
	}
	versions := releasedVersionsSorted(st, pkg)
	for _, v := range versions {
		if compareVersions(v, currentVersion) <= 0 {
			continue
		}
		if !versionInAnyRange(v, advisory.Ranges) {
			return v, true
		}
	}
	return "", false
}

func (s *Service) handleSummary(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	principal, ok := s.authenticateLocked(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "unauthenticated", "unauthenticated")
		return
	}
	if !hasPermission(principal, "ops") {
		s.writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}

	day := s.state.HighestAcceptedDay
	overdue := 0
	exploitedOpen := 0
	var risk int64
	for _, exp := range s.state.OpenExposures {
		if day > exp.FixBy {
			overdue++
		}
		ad := s.state.Advisories[exp.AdvisoryID]
		if ad != nil && ad.ExploitedDay != nil {
			exploitedOpen++
		}
		risk += s.exposureWeightLocked(exp, day)
	}

	s.writeJSON(w, http.StatusOK, map[string]any{
		"day":            day,
		"open_exposures": len(s.state.OpenExposures),
		"overdue":        overdue,
		"exploited_open": exploitedOpen,
		"risk":           risk,
	})
}

func (s *Service) exposureWeightLocked(exp *OpenExposure, day int) int64 {
	ad := s.state.Advisories[exp.AdvisoryID]
	if ad == nil {
		return 0
	}
	criticality, _ := s.effectiveDeploymentAtDayLocked(exp.DeploymentID, day)
	weight := int64(criticality * ad.Severity)
	if ad.ExploitedDay != nil && *ad.ExploitedDay <= day {
		weight *= 10
	}
	if day > exp.FixBy {
		weight *= 5
	}
	return weight
}

func (s *Service) effectiveDeploymentAtDayLocked(deploymentID string, day int) (int, []int) {
	dep := s.state.Deployments[deploymentID]
	if dep == nil {
		return 0, nil
	}
	criticality := dep.BaseCriticality
	windows := cloneIntSlice(dep.BaseWindows)
	changes := s.state.Changes[deploymentID]
	for _, ch := range changes {
		if ch.Day > day {
			break
		}
		if ch.Criticality != nil {
			criticality = *ch.Criticality
		}
		if ch.Windows != nil {
			windows = cloneIntSlice(ch.Windows)
		}
	}
	return criticality, windows
}

func dayInWindows(day int, windows []int) bool {
	mod := day % 7
	for _, w := range windows {
		if w == mod {
			return true
		}
	}
	return false
}

func (s *Service) openExposureByAdvisoryPublicationLocked(advisory *Advisory, day int) {
	for depID, scan := range s.state.Scans {
		if scan == nil {
			continue
		}
		version, ok := scan.Packages[advisory.Package]
		if !ok {
			continue
		}
		if !versionInAnyRange(version, advisory.Ranges) {
			continue
		}
		key := exposureKey(depID, advisory.AdvisoryID)
		if s.state.OpenExposures[key] != nil {
			continue
		}
		fixBy := computeFixBy(day, advisory.Severity)
		history := ExposureHistoryRecord{
			DeploymentID: depID,
			AdvisoryID:   advisory.AdvisoryID,
			Package:      advisory.Package,
			Version:      version,
			OpenedDay:    day,
			FixBy:        fixBy,
		}
		hidx := len(s.state.ExposureHistory)
		s.state.ExposureHistory = append(s.state.ExposureHistory, history)
		s.state.OpenExposures[key] = &OpenExposure{
			DeploymentID: depID,
			AdvisoryID:   advisory.AdvisoryID,
			Package:      advisory.Package,
			Version:      version,
			OpenedDay:    day,
			FixBy:        fixBy,
			HistoryIndex: hidx,
		}
	}
}

func (s *Service) recomputeDeploymentExposuresOnScanLocked(deploymentID string, day int) {
	scan := s.state.Scans[deploymentID]
	if scan == nil {
		return
	}
	for _, advisory := range s.state.Advisories {
		key := exposureKey(deploymentID, advisory.AdvisoryID)
		currentExposure := s.state.OpenExposures[key]
		currentVersion, hasPackage := scan.Packages[advisory.Package]
		vulnerable := hasPackage && versionInAnyRange(currentVersion, advisory.Ranges)

		switch {
		case vulnerable && currentExposure == nil:
			fixBy := computeFixBy(day, advisory.Severity)
			rec := ExposureHistoryRecord{
				DeploymentID: deploymentID,
				AdvisoryID:   advisory.AdvisoryID,
				Package:      advisory.Package,
				Version:      currentVersion,
				OpenedDay:    day,
				FixBy:        fixBy,
			}
			hidx := len(s.state.ExposureHistory)
			s.state.ExposureHistory = append(s.state.ExposureHistory, rec)
			s.state.OpenExposures[key] = &OpenExposure{
				DeploymentID: deploymentID,
				AdvisoryID:   advisory.AdvisoryID,
				Package:      advisory.Package,
				Version:      currentVersion,
				OpenedDay:    day,
				FixBy:        fixBy,
				HistoryIndex: hidx,
			}
		case vulnerable && currentExposure != nil:
			currentExposure.Version = currentVersion
			if currentExposure.HistoryIndex >= 0 && currentExposure.HistoryIndex < len(s.state.ExposureHistory) {
				s.state.ExposureHistory[currentExposure.HistoryIndex].Version = currentVersion
			}
		case !vulnerable && currentExposure != nil:
			if currentExposure.HistoryIndex >= 0 && currentExposure.HistoryIndex < len(s.state.ExposureHistory) {
				closedDay := day
				s.state.ExposureHistory[currentExposure.HistoryIndex].ClosedDay = &closedDay
			}
			delete(s.state.OpenExposures, key)
		}
	}
}

func exposureKey(deploymentID, advisoryID string) string {
	return deploymentID + "|" + advisoryID
}

func computeFixBy(openedDay, severity int) int {
	switch {
	case severity >= 90:
		return openedDay + 7
	case severity >= 70:
		return openedDay + 30
	case severity >= 40:
		return openedDay + 90
	default:
		return openedDay + 180
	}
}

func raiseHighestDay(st *State, day, status int) {
	if status != http.StatusOK && status != http.StatusCreated {
		return
	}
	if day > st.HighestAcceptedDay {
		st.HighestAcceptedDay = day
	}
}

func versionInAnyRange(version string, ranges []RangeSpec) bool {
	for _, rg := range ranges {
		if versionInRange(version, rg) {
			return true
		}
	}
	return false
}

func versionInRange(version string, rg RangeSpec) bool {
	if rg.Introduced != nil && compareVersions(version, *rg.Introduced) < 0 {
		return false
	}
	if rg.Fixed != nil && compareVersions(version, *rg.Fixed) >= 0 {
		return false
	}
	return true
}

func isReleaseKnown(st *State, pkg, version string) bool {
	versions := st.Releases[pkg]
	if versions == nil {
		return false
	}
	return versions[version]
}

func releasedVersionsSorted(st *State, pkg string) []string {
	versions := st.Releases[pkg]
	if versions == nil {
		return nil
	}
	out := make([]string, 0, len(versions))
	for v := range versions {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		return compareVersions(out[i], out[j]) < 0
	})
	return out
}

func isValidID(v string) bool {
	return idPattern.MatchString(v)
}

func isValidPackage(v string) bool {
	return packagePattern.MatchString(v)
}

func isValidVersion(v string) bool {
	return versionPattern.MatchString(v)
}

func parseVersion(v string) semver {
	parts := strings.Split(v, ".")
	maj, _ := strconv.ParseInt(parts[0], 10, 64)
	min, _ := strconv.ParseInt(parts[1], 10, 64)
	pat, _ := strconv.ParseInt(parts[2], 10, 64)
	return semver{major: maj, minor: min, patch: pat}
}

func compareVersions(left, right string) int {
	lv := parseVersion(left)
	rv := parseVersion(right)
	if lv.major != rv.major {
		if lv.major < rv.major {
			return -1
		}
		return 1
	}
	if lv.minor != rv.minor {
		if lv.minor < rv.minor {
			return -1
		}
		return 1
	}
	if lv.patch != rv.patch {
		if lv.patch < rv.patch {
			return -1
		}
		return 1
	}
	return 0
}

func validateWindows(windows []int) error {
	if len(windows) == 0 {
		return fmt.Errorf("invalid windows")
	}
	seen := map[int]bool{}
	for _, w := range windows {
		if w < 0 || w > 6 {
			return fmt.Errorf("invalid windows")
		}
		if seen[w] {
			return fmt.Errorf("invalid windows")
		}
		seen[w] = true
	}
	return nil
}

func errorBody(code, message string) map[string]any {
	return map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	}
}

func mustMarshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
