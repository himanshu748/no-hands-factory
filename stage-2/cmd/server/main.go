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
	exportFormatVersion    = "exposure-stage2-v1"
	legacyExportFormatV1  = "exposure-stage1-v1"
	maxBodyBytes           = 4 << 20
	defaultEcosystem       = "plain"
	ecoPlain               = "plain"
	ecoWren                = "wren"
	ecoHeron               = "heron"
	ecoCrane               = "crane"
	storagePkgKeySeparator = "|"
)

var (
	idPattern          = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	packagePattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	plainVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
	wrenVersionPattern  = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)
	heronVersionPattern = regexp.MustCompile(`^(?:(0|[1-9][0-9]{0,8})!)?((?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,4})(?:(a|b|rc|\.post|\.dev)(0|[1-9][0-9]{0,8}))?$`)
	craneVersionPattern = regexp.MustCompile(`^(?:(0|[1-9][0-9]{0,8}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?$`)
	craneValidRun       = regexp.MustCompile(`^[0-9A-Za-z.+~]+$`)
	numericRunPattern   = regexp.MustCompile(`^[0-9]+$`)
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
	Yanks              map[string]map[string]int                `json:"yanks"`
	Advisories         map[string]*Advisory                     `json:"advisories"`
	Scans              map[string]*ScanState                    `json:"scans"`
	Changes            map[string][]DeploymentChange            `json:"changes"`
	Freezes            []FreezeRecord                           `json:"freezes"`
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
	YankEvents         []YankEvent                              `json:"yank_events"`
	FreezeEvents       []FreezeRecord                           `json:"freeze_events"`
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
	Ecosystem    string      `json:"ecosystem"`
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
	Ecosystem    string `json:"ecosystem"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	OpenedDay    int    `json:"opened_day"`
	FixBy        int    `json:"fix_by"`
	HistoryIndex int    `json:"history_index"`
}

type ExposureHistoryRecord struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	Ecosystem    string `json:"ecosystem"`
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
	Ecosystem    string `json:"ecosystem"`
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
	Ecosystem string `json:"ecosystem"`
	Package string `json:"package"`
	Version string `json:"version"`
	Day     int    `json:"day"`
}

type YankEvent struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Day       int    `json:"day"`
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
	Ecosystem *string `json:"ecosystem"`
	Package   string  `json:"package"`
	Version   string  `json:"version"`
	Day       *int    `json:"day"`
}

type AdvisoryRequest struct {
	AdvisoryID string      `json:"advisory_id"`
	Ecosystem  *string     `json:"ecosystem"`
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
	Ecosystem string `json:"ecosystem,omitempty"`
	Package   string `json:"package"`
	Version   string `json:"version"`
}

type FreezeRecord struct {
	DeploymentID string `json:"deployment_id"`
	From         int    `json:"from"`
	Until        int    `json:"until"`
	Day          int    `json:"day"`
}

type ScanPackageRequest struct {
	Ecosystem *string `json:"ecosystem"`
	Package   string  `json:"package"`
	Version   string  `json:"version"`
}

type ScanRequest struct {
	Day      *int                `json:"day"`
	Packages []ScanPackageRequest `json:"packages"`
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

type YankRequest struct {
	Ecosystem *string `json:"ecosystem"`
	Package   string  `json:"package"`
	Version   string  `json:"version"`
	Day       *int    `json:"day"`
}

type FreezeRequest struct {
	DeploymentID string `json:"deployment_id"`
	From         *int   `json:"from"`
	Until        *int   `json:"until"`
	Day          *int   `json:"day"`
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
	case path == "/dashboard" && r.Method == http.MethodGet:
		s.handleDashboard(w, r)
		return
	case path == "/tokens" && r.Method == http.MethodPost:
		s.handleTokens(w, r)
		return
	case path == "/releases" && r.Method == http.MethodPost:
		s.handleReleases(w, r)
		return
	case path == "/yanks" && r.Method == http.MethodPost:
		s.handleYanks(w, r)
		return
	case path == "/advisories" && r.Method == http.MethodPost:
		s.handleAdvisories(w, r)
		return
	case path == "/freezes" && r.Method == http.MethodPost:
		s.handleFreezes(w, r)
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
	if (doc.Format != exportFormatVersion && doc.Format != legacyExportFormatV1) || doc.State == nil {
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
		Yanks:              map[string]map[string]int{},
		Advisories:         map[string]*Advisory{},
		Scans:              map[string]*ScanState{},
		Changes:            map[string][]DeploymentChange{},
		Freezes:            []FreezeRecord{},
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
		YankEvents:         []YankEvent{},
		FreezeEvents:       []FreezeRecord{},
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
	if st.Yanks == nil {
		st.Yanks = map[string]map[string]int{}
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
	if st.Freezes == nil {
		st.Freezes = []FreezeRecord{}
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
	if st.YankEvents == nil {
		st.YankEvents = []YankEvent{}
	}
	if st.FreezeEvents == nil {
		st.FreezeEvents = []FreezeRecord{}
	}
	if st.PlanEvents == nil {
		st.PlanEvents = []Plan{}
	}

	// Migrate Stage-1 package map keys to Stage-2 ecosystem-aware keys.
	migratedReleases := map[string]map[string]bool{}
	for rawPkgKey, versions := range st.Releases {
		ecosystem, pkg := decodeOrDefaultPackageKey(rawPkgKey)
		full := packageKey(ecosystem, pkg)
		if migratedReleases[full] == nil {
			migratedReleases[full] = map[string]bool{}
		}
		for version := range versions {
			migratedReleases[full][version] = true
		}
	}
	st.Releases = migratedReleases

	migratedYanks := map[string]map[string]int{}
	for rawPkgKey, yanked := range st.Yanks {
		ecosystem, pkg := decodeOrDefaultPackageKey(rawPkgKey)
		full := packageKey(ecosystem, pkg)
		if migratedYanks[full] == nil {
			migratedYanks[full] = map[string]int{}
		}
		for version, day := range yanked {
			migratedYanks[full][version] = day
		}
	}
	st.Yanks = migratedYanks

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
			continue
		}
		migratedScan := map[string]string{}
		for rawPkgKey, version := range scan.Packages {
			ecosystem, pkg := decodeOrDefaultPackageKey(rawPkgKey)
			migratedScan[packageKey(ecosystem, pkg)] = version
		}
		scan.Packages = migratedScan
	}

	for _, advisory := range st.Advisories {
		if advisory == nil {
			continue
		}
		if advisory.Ecosystem == "" {
			advisory.Ecosystem = defaultEcosystem
		}
	}

	for _, exp := range st.OpenExposures {
		if exp == nil {
			continue
		}
		if exp.Ecosystem == "" {
			exp.Ecosystem = defaultEcosystem
		}
	}
	for idx := range st.ExposureHistory {
		if st.ExposureHistory[idx].Ecosystem == "" {
			st.ExposureHistory[idx].Ecosystem = defaultEcosystem
		}
	}
	for idx := range st.PlanEvents {
		for uidx := range st.PlanEvents[idx].Upgrades {
			if st.PlanEvents[idx].Upgrades[uidx].Ecosystem == "" {
				st.PlanEvents[idx].Upgrades[uidx].Ecosystem = defaultEcosystem
			}
		}
	}
	for _, plan := range st.Plans {
		if plan == nil {
			continue
		}
		for uidx := range plan.Upgrades {
			if plan.Upgrades[uidx].Ecosystem == "" {
				plan.Upgrades[uidx].Ecosystem = defaultEcosystem
			}
		}
	}
	for idx := range st.ReleaseEvents {
		if st.ReleaseEvents[idx].Ecosystem == "" {
			st.ReleaseEvents[idx].Ecosystem = defaultEcosystem
		}
	}
	for idx := range st.YankEvents {
		if st.YankEvents[idx].Ecosystem == "" {
			st.YankEvents[idx].Ecosystem = defaultEcosystem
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
		ecosystem, packageName := decodeOrDefaultPackageKey(pkg)
		if !isValidEcosystem(ecosystem) || !isValidPackage(packageName) {
			return fmt.Errorf("invalid release package")
		}
		if versions == nil {
			return fmt.Errorf("invalid release versions")
		}
		for v := range versions {
			if !isValidVersionForEcosystem(ecosystem, v) {
				return fmt.Errorf("invalid release version")
			}
		}
	}
	for pkg, yanked := range st.Yanks {
		ecosystem, packageName := decodeOrDefaultPackageKey(pkg)
		if !isValidEcosystem(ecosystem) || !isValidPackage(packageName) {
			return fmt.Errorf("invalid yanked package")
		}
		if yanked == nil {
			continue
		}
		for version, day := range yanked {
			if day < 0 || !isValidVersionForEcosystem(ecosystem, version) {
				return fmt.Errorf("invalid yanked release")
			}
			if !isReleaseKnown(st, ecosystem, packageName, version) {
				return fmt.Errorf("invalid yanked release")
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
			ecosystem, packageName := decodeOrDefaultPackageKey(pkg)
			if !isValidEcosystem(ecosystem) || !isValidPackage(packageName) || !isValidVersionForEcosystem(ecosystem, ver) || !isReleaseKnown(st, ecosystem, packageName, ver) {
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
		if !depIDs[exp.DeploymentID] || st.Advisories[exp.AdvisoryID] == nil || !isValidEcosystem(exp.Ecosystem) || !isValidPackage(exp.Package) || !isValidVersionForEcosystem(exp.Ecosystem, exp.Version) {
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
		if !depIDs[item.DeploymentID] || st.Advisories[item.AdvisoryID] == nil || !isValidEcosystem(item.Ecosystem) || !isValidPackage(item.Package) || !isValidVersionForEcosystem(item.Ecosystem, item.Version) {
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
			if !depIDs[up.DeploymentID] || !isValidEcosystem(up.Ecosystem) || !isValidPackage(up.Package) || !isValidVersionForEcosystem(up.Ecosystem, up.Version) || !isReleaseKnown(st, up.Ecosystem, up.Package, up.Version) {
				return fmt.Errorf("invalid plan upgrade")
			}
		}
	}

	for _, freeze := range st.Freezes {
		if !depIDs[freeze.DeploymentID] || freeze.Day < 0 || freeze.From < freeze.Day || freeze.Until < freeze.From {
			return fmt.Errorf("invalid freeze")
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
	if (doc.Format != exportFormatVersion && doc.Format != legacyExportFormatV1) || doc.State == nil {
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
	ecosystem, day, err := validateReleaseRequest(req)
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

	if isReleaseKnown(s.state, ecosystem, req.Package, req.Version) {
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

	pkgKey := packageKey(ecosystem, req.Package)
	if s.state.Releases[pkgKey] == nil {
		s.state.Releases[pkgKey] = map[string]bool{}
	}
	s.state.Releases[pkgKey][req.Version] = true
	s.state.ReleaseEvents = append(s.state.ReleaseEvents, ReleaseEvent{Ecosystem: ecosystem, Package: req.Package, Version: req.Version, Day: day})
	raiseHighestDay(s.state, day, http.StatusCreated)

	response := map[string]any{"release": map[string]any{
		"ecosystem": ecosystem,
		"package":   req.Package,
		"version":   req.Version,
		"day":       day,
	}}
	body := mustMarshal(response)
	s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusCreated, body)
	if err := s.saveLocked(); err != nil {
		s.writeInternalError(w)
		return
	}
	s.writeRawJSON(w, http.StatusCreated, body)
}

func validateReleaseRequest(req ReleaseRequest) (string, int, error) {
	ecosystem := normalizeEcosystemPtr(req.Ecosystem)
	if !isValidEcosystem(ecosystem) {
		return "", 0, fmt.Errorf("invalid ecosystem")
	}
	if !isValidPackage(req.Package) {
		return "", 0, fmt.Errorf("invalid package")
	}
	if !isValidVersionForEcosystem(ecosystem, req.Version) {
		return "", 0, fmt.Errorf("invalid version")
	}
	if req.Day == nil || *req.Day < 0 {
		return "", 0, fmt.Errorf("invalid day")
	}
	return ecosystem, *req.Day, nil
}

func (s *Service) handleYanks(w http.ResponseWriter, r *http.Request) {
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

	var req YankRequest
	_, canon, err := readBodyAndDecodeStrict(r, &req)
	if err != nil {
		s.writeValidationFailed(w, "invalid body")
		return
	}
	ecosystem, pkg, version, day, err := validateYankRequest(req)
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

	releasedText, _, exists := findReleasedVersionText(s.state, ecosystem, pkg, version)
	if !exists {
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

	pkgKey := packageKey(ecosystem, pkg)
	if s.state.Yanks[pkgKey] == nil {
		s.state.Yanks[pkgKey] = map[string]int{}
	}
	if _, yanked := s.state.Yanks[pkgKey][releasedText]; yanked {
		resp := errorBody("already_yanked", "release already yanked")
		body := mustMarshal(resp)
		s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusConflict, body)
		if err := s.saveLocked(); err != nil {
			s.writeInternalError(w)
			return
		}
		s.writeRawJSON(w, http.StatusConflict, body)
		return
	}

	s.state.Yanks[pkgKey][releasedText] = day
	s.state.YankEvents = append(s.state.YankEvents, YankEvent{Ecosystem: ecosystem, Package: pkg, Version: releasedText, Day: day})
	raiseHighestDay(s.state, day, http.StatusOK)

	resp := map[string]any{"yank": map[string]any{
		"ecosystem": ecosystem,
		"package":   pkg,
		"version":   releasedText,
		"day":       day,
	}}
	body := mustMarshal(resp)
	s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusOK, body)
	if err := s.saveLocked(); err != nil {
		s.writeInternalError(w)
		return
	}
	s.writeRawJSON(w, http.StatusOK, body)
}

func validateYankRequest(req YankRequest) (ecosystem, pkg, version string, day int, err error) {
	ecosystem = normalizeEcosystemPtr(req.Ecosystem)
	if !isValidEcosystem(ecosystem) {
		return "", "", "", 0, fmt.Errorf("invalid ecosystem")
	}
	if !isValidPackage(req.Package) {
		return "", "", "", 0, fmt.Errorf("invalid package")
	}
	if !isValidVersionForEcosystem(ecosystem, req.Version) {
		return "", "", "", 0, fmt.Errorf("invalid version")
	}
	if req.Day == nil || *req.Day < 0 {
		return "", "", "", 0, fmt.Errorf("invalid day")
	}
	return ecosystem, req.Package, req.Version, *req.Day, nil
}

func (s *Service) handleFreezes(w http.ResponseWriter, r *http.Request) {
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

	var req FreezeRequest
	_, canon, err := readBodyAndDecodeStrict(r, &req)
	if err != nil {
		s.writeValidationFailed(w, "invalid body")
		return
	}
	freeze, err := validateFreezeRequest(req)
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

	if freeze.Day < s.state.HighestAcceptedDay {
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

	dep := s.state.Deployments[freeze.DeploymentID]
	if dep == nil {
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
	if principal.Kind == "team" && dep.TeamID != principal.TeamID {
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

	s.state.Freezes = append(s.state.Freezes, freeze)
	s.state.FreezeEvents = append(s.state.FreezeEvents, freeze)
	raiseHighestDay(s.state, freeze.Day, http.StatusCreated)

	resp := map[string]any{"freeze": map[string]any{
		"deployment_id": freeze.DeploymentID,
		"from":          freeze.From,
		"until":         freeze.Until,
		"day":           freeze.Day,
	}}
	body := mustMarshal(resp)
	s.storeIdempotencyLocked(caller, key, r.URL.Path, canon, http.StatusCreated, body)
	if err := s.saveLocked(); err != nil {
		s.writeInternalError(w)
		return
	}
	s.writeRawJSON(w, http.StatusCreated, body)
}

func validateFreezeRequest(req FreezeRequest) (FreezeRecord, error) {
	if !isValidID(req.DeploymentID) {
		return FreezeRecord{}, fmt.Errorf("invalid deployment id")
	}
	if req.Day == nil || *req.Day < 0 {
		return FreezeRecord{}, fmt.Errorf("invalid day")
	}
	if req.From == nil || *req.From < *req.Day {
		return FreezeRecord{}, fmt.Errorf("invalid from")
	}
	if req.Until == nil || *req.Until < *req.From {
		return FreezeRecord{}, fmt.Errorf("invalid until")
	}
	return FreezeRecord{DeploymentID: req.DeploymentID, From: *req.From, Until: *req.Until, Day: *req.Day}, nil
}

func (s *Service) handleDashboard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<!doctype html>
<html><head><meta charset="utf-8"><title>Exposure Dashboard</title></head>
<body>
  <div>
    <input data-testid="dashboard-token" id="dashboard-token" type="text" />
    <button data-testid="dashboard-open" id="dashboard-open" type="button">Open</button>
    <button data-testid="dashboard-refresh" id="dashboard-refresh" type="button">Refresh</button>
    <select data-testid="exposures-ecosystem" id="exposures-ecosystem">
      <option value="">all</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </div>
  <div data-testid="dashboard-error" id="dashboard-error" style="display:none;"></div>
  <div id="summary" style="display:none;">
    <div data-testid="summary-day" id="summary-day"></div>
    <div data-testid="summary-open-exposures" id="summary-open-exposures"></div>
    <div data-testid="summary-overdue" id="summary-overdue"></div>
    <div data-testid="summary-exploited-open" id="summary-exploited-open"></div>
    <div data-testid="summary-risk" id="summary-risk"></div>
  </div>
  <div data-testid="exposures" id="exposures" style="display:none;"></div>
<script>
const tokenInput = document.getElementById('dashboard-token');
const openBtn = document.getElementById('dashboard-open');
const refreshBtn = document.getElementById('dashboard-refresh');
const ecoSelect = document.getElementById('exposures-ecosystem');
const errorEl = document.getElementById('dashboard-error');
const summaryEl = document.getElementById('summary');
const exposuresEl = document.getElementById('exposures');
let opened = false;

function hideFleet() {
  summaryEl.style.display = 'none';
  exposuresEl.style.display = 'none';
  exposuresEl.innerHTML = '';
}

function setError(msg) {
  errorEl.textContent = msg;
  errorEl.style.display = 'block';
}

function clearError() {
  errorEl.textContent = '';
  errorEl.style.display = 'none';
}

function setSummary(summary) {
  document.getElementById('summary-day').textContent = String(summary.day);
  document.getElementById('summary-open-exposures').textContent = String(summary.open_exposures);
  document.getElementById('summary-overdue').textContent = String(summary.overdue);
  document.getElementById('summary-exploited-open').textContent = String(summary.exploited_open);
  document.getElementById('summary-risk').textContent = String(summary.risk);
}

function exposureState(exp) {
  if (exp.exploited) return 'exploited';
  if (exp.overdue) return 'overdue';
  return 'open';
}

function renderExposures(exposures) {
  exposuresEl.innerHTML = '';
  for (const exp of exposures.slice(0, 50)) {
    const key = exp.deployment_id + '/' + exp.advisory_id;
    const row = document.createElement('div');
    row.setAttribute('data-testid', 'exposure-' + key);

    const pkg = document.createElement('div');
    pkg.setAttribute('data-testid', 'exposure-' + key + '-package');
    pkg.textContent = exp.ecosystem + ' ' + exp.package;

    const ver = document.createElement('div');
    ver.setAttribute('data-testid', 'exposure-' + key + '-version');
    ver.textContent = exp.version;

    const due = document.createElement('div');
    due.setAttribute('data-testid', 'exposure-' + key + '-due');
    due.textContent = String(exp.fix_by);

    const state = document.createElement('div');
    state.setAttribute('data-testid', 'exposure-' + key + '-state');
    state.textContent = exposureState(exp);

    row.appendChild(pkg);
    row.appendChild(ver);
    row.appendChild(due);
    row.appendChild(state);
    exposuresEl.appendChild(row);
  }
}

async function loadFleet() {
  const token = tokenInput.value.trim();
  const headers = token ? { 'Authorization': 'Bearer ' + token } : {};
  const eco = ecoSelect.value;
  const query = eco ? ('?limit=50&ecosystem=' + encodeURIComponent(eco)) : '?limit=50';
  const [summaryRes, exposuresRes] = await Promise.all([
    fetch('/summary', { headers }),
    fetch('/exposures' + query, { headers })
  ]);

  if (summaryRes.status !== 200 || exposuresRes.status !== 200) {
    opened = false;
    hideFleet();
    setError('invalid ops token');
    return;
  }

  const summary = await summaryRes.json();
  const exposuresPayload = await exposuresRes.json();
  clearError();
  setSummary(summary);
  renderExposures(exposuresPayload.exposures || []);
  summaryEl.style.display = 'block';
  exposuresEl.style.display = 'block';
  opened = true;
}

openBtn.addEventListener('click', () => { loadFleet(); });
refreshBtn.addEventListener('click', () => { if (opened) loadFleet(); });
ecoSelect.addEventListener('change', () => { if (opened) loadFleet(); });

hideFleet();
</script>
</body></html>`))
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
	ecosystem, day, err := validateAdvisoryRequest(req)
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
		Ecosystem:    ecosystem,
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

func validateAdvisoryRequest(req AdvisoryRequest) (string, int, error) {
	ecosystem := normalizeEcosystemPtr(req.Ecosystem)
	if !isValidEcosystem(ecosystem) {
		return "", 0, fmt.Errorf("invalid ecosystem")
	}
	if !isValidID(req.AdvisoryID) {
		return "", 0, fmt.Errorf("invalid advisory id")
	}
	if !isValidPackage(req.Package) {
		return "", 0, fmt.Errorf("invalid package")
	}
	if len(req.Ranges) < 1 || len(req.Ranges) > 10 {
		return "", 0, fmt.Errorf("invalid ranges")
	}
	for _, rg := range req.Ranges {
		if err := validateRange(ecosystem, rg); err != nil {
			return "", 0, err
		}
	}
	if req.Severity == nil || *req.Severity < 0 || *req.Severity > 100 {
		return "", 0, fmt.Errorf("invalid severity")
	}
	if req.Likelihood == nil || *req.Likelihood < 0 || *req.Likelihood > 1000 {
		return "", 0, fmt.Errorf("invalid likelihood")
	}
	if req.Day == nil || *req.Day < 0 {
		return "", 0, fmt.Errorf("invalid day")
	}
	return ecosystem, *req.Day, nil
}

func validateRange(ecosystem string, rg RangeSpec) error {
	if rg.Introduced != nil {
		if !isValidVersionForEcosystem(ecosystem, *rg.Introduced) {
			return fmt.Errorf("invalid introduced version")
		}
	}
	if rg.Fixed != nil {
		if !isValidVersionForEcosystem(ecosystem, *rg.Fixed) {
			return fmt.Errorf("invalid fixed version")
		}
	}
	if rg.Introduced != nil && rg.Fixed != nil {
		if compareVersionsForEcosystem(ecosystem, *rg.Introduced, *rg.Fixed) >= 0 {
			return fmt.Errorf("invalid range")
		}
	}
	return nil
}

func validateAdvisory(ad *Advisory) error {
	if !isValidID(ad.AdvisoryID) || !isValidEcosystem(ad.Ecosystem) || !isValidPackage(ad.Package) || ad.PublishedDay < 0 {
		return fmt.Errorf("invalid advisory")
	}
	if ad.Severity < 0 || ad.Severity > 100 || ad.Likelihood < 0 || ad.Likelihood > 1000 {
		return fmt.Errorf("invalid advisory bounds")
	}
	if len(ad.Ranges) < 1 || len(ad.Ranges) > 10 {
		return fmt.Errorf("invalid advisory ranges")
	}
	for _, rg := range ad.Ranges {
		if err := validateRange(ad.Ecosystem, rg); err != nil {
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
		"ecosystem":     ad.Ecosystem,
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
		ecosystem := normalizeEcosystemPtr(item.Ecosystem)
		if !isReleaseKnown(s.state, ecosystem, item.Package, item.Version) {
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
		ecosystem := normalizeEcosystemPtr(item.Ecosystem)
		scan.Packages[packageKey(ecosystem, item.Package)] = item.Version
	}
	s.state.Scans[deploymentID] = scan
	s.state.ScanEvents = append(s.state.ScanEvents, ScanEvent{
		DeploymentID: deploymentID,
		Day:          day,
		Packages:     cloneScanPackages(req.Packages),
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

func cloneScanPackages(in []ScanPackageRequest) []PackageVersion {
	out := make([]PackageVersion, len(in))
	for i, pkg := range in {
		out[i] = PackageVersion{
			Ecosystem: normalizeEcosystemPtr(pkg.Ecosystem),
			Package:   pkg.Package,
			Version:   pkg.Version,
		}
	}
	return out
}

func validateScanRequest(req ScanRequest) (int, error) {
	if req.Day == nil || *req.Day < 0 {
		return 0, fmt.Errorf("invalid day")
	}
	seen := map[string]bool{}
	for _, item := range req.Packages {
		ecosystem := normalizeEcosystemPtr(item.Ecosystem)
		if !isValidEcosystem(ecosystem) || !isValidPackage(item.Package) || !isValidVersionForEcosystem(ecosystem, item.Version) {
			return 0, fmt.Errorf("invalid package version")
		}
		key := packageKey(ecosystem, item.Package)
		if seen[key] {
			return 0, fmt.Errorf("duplicate package")
		}
		seen[key] = true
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
	keys := make([]pkgRef, 0, len(packages))
	for pkgKey := range packages {
		ecosystem, pkg := decodeOrDefaultPackageKey(pkgKey)
		keys = append(keys, pkgRef{Ecosystem: ecosystem, Package: pkg})
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Ecosystem != keys[j].Ecosystem {
			return keys[i].Ecosystem < keys[j].Ecosystem
		}
		return keys[i].Package < keys[j].Package
	})
	out := make([]PackageVersion, 0, len(keys))
	for _, key := range keys {
		storageKey := packageKey(key.Ecosystem, key.Package)
		out = append(out, PackageVersion{Ecosystem: key.Ecosystem, Package: key.Package, Version: packages[storageKey]})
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

	filterEcosystem := ""
	if raw := query.Get("ecosystem"); raw != "" {
		if !isValidEcosystem(raw) {
			s.writeValidationFailed(w, "invalid ecosystem")
			return
		}
		filterEcosystem = raw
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
		if filterEcosystem != "" && exp.Ecosystem != filterEcosystem {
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
			"ecosystem":     exp.Ecosystem,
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
		if s.isDeploymentFrozenOnDayLocked(exp.DeploymentID, day) {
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
		current, ok := scan.Packages[packageKey(exp.Ecosystem, exp.Package)]
		if !ok {
			continue
		}
		adv := s.state.Advisories[exp.AdvisoryID]
		if adv == nil {
			continue
		}
		if _, ok := findUpgradeForAdvisoryAtDay(s.state, adv, current, day); !ok {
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
	sharedGroups := make([]Upgrade, 0)
	slotsUsed := 0

	for {
		addedInPass := false
		for _, cand := range cands {
			exp := cand.exposure
			depPkg := exposurePackageChoiceKey(exp.DeploymentID, exp.Ecosystem, exp.Package)
			if chosen[depPkg] {
				continue
			}
			scan := s.state.Scans[exp.DeploymentID]
			if scan == nil {
				continue
			}
			current, ok := scan.Packages[packageKey(exp.Ecosystem, exp.Package)]
			if !ok {
				continue
			}
			adv := s.state.Advisories[exp.AdvisoryID]
			if adv == nil {
				continue
			}
			version, ok := findUpgradeForAdvisoryAtDayWithSlots(s.state, adv, current, day, slotsUsed, slots, sharedGroups)
			if !ok {
				continue
			}

			candidateUpgrade := Upgrade{DeploymentID: exp.DeploymentID, Ecosystem: exp.Ecosystem, Package: exp.Package, Version: version}
			delta := slotDelta(candidateUpgrade, sharedGroups)
			if slotsUsed+delta > slots {
				continue
			}

			chosen[depPkg] = true
			upgrades = append(upgrades, candidateUpgrade)
			slotsUsed += delta
			sharedGroups = ensureSharedSlotGroup(sharedGroups, candidateUpgrade)
			addedInPass = true
		}
		if !addedInPass {
			break
		}
	}

	return &Plan{Day: day, Slots: slots, Upgrades: upgrades}
}

func findUpgradeForAdvisoryAtDay(st *State, advisory *Advisory, currentVersion string, day int) (string, bool) {
	if advisory == nil {
		return "", false
	}
	versions := releasedVersionsSorted(st, advisory.Ecosystem, advisory.Package)
	for _, v := range versions {
		if compareVersionsForEcosystem(advisory.Ecosystem, v, currentVersion) <= 0 {
			continue
		}
		if isYankedAtDay(st, advisory.Ecosystem, advisory.Package, v, day) {
			continue
		}
		if !versionInAnyRange(advisory.Ecosystem, v, advisory.Ranges) {
			return v, true
		}
	}
	return "", false
}

func findUpgradeForAdvisoryAtDayWithSlots(st *State, advisory *Advisory, currentVersion string, day, slotsUsed, slots int, groups []Upgrade) (string, bool) {
	if advisory == nil {
		return "", false
	}
	versions := releasedVersionsSorted(st, advisory.Ecosystem, advisory.Package)
	for _, v := range versions {
		if compareVersionsForEcosystem(advisory.Ecosystem, v, currentVersion) <= 0 {
			continue
		}
		if isYankedAtDay(st, advisory.Ecosystem, advisory.Package, v, day) {
			continue
		}
		if versionInAnyRange(advisory.Ecosystem, v, advisory.Ranges) {
			continue
		}
		delta := slotDelta(Upgrade{Ecosystem: advisory.Ecosystem, Package: advisory.Package, Version: v}, groups)
		if slotsUsed+delta <= slots {
			return v, true
		}
	}
	return "", false
}

func exposurePackageChoiceKey(deploymentID, ecosystem, pkg string) string {
	return deploymentID + "|" + ecosystem + "|" + pkg
}

func slotDelta(upgrade Upgrade, groups []Upgrade) int {
	if upgrade.Ecosystem == ecoPlain {
		return 1
	}
	for _, group := range groups {
		if group.Ecosystem != upgrade.Ecosystem || group.Package != upgrade.Package {
			continue
		}
		if compareVersionsForEcosystem(upgrade.Ecosystem, group.Version, upgrade.Version) == 0 {
			return 0
		}
	}
	return 1
}

func ensureSharedSlotGroup(groups []Upgrade, upgrade Upgrade) []Upgrade {
	if upgrade.Ecosystem == ecoPlain {
		return groups
	}
	for _, group := range groups {
		if group.Ecosystem != upgrade.Ecosystem || group.Package != upgrade.Package {
			continue
		}
		if compareVersionsForEcosystem(upgrade.Ecosystem, group.Version, upgrade.Version) == 0 {
			return groups
		}
	}
	return append(groups, Upgrade{Ecosystem: upgrade.Ecosystem, Package: upgrade.Package, Version: upgrade.Version})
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

func (s *Service) isDeploymentFrozenOnDayLocked(deploymentID string, day int) bool {
	for _, freeze := range s.state.Freezes {
		if freeze.DeploymentID != deploymentID {
			continue
		}
		if day >= freeze.From && day <= freeze.Until {
			return true
		}
	}
	return false
}

func (s *Service) openExposureByAdvisoryPublicationLocked(advisory *Advisory, day int) {
	pkgKey := packageKey(advisory.Ecosystem, advisory.Package)
	for depID, scan := range s.state.Scans {
		if scan == nil {
			continue
		}
		version, ok := scan.Packages[pkgKey]
		if !ok {
			continue
		}
		if !versionInAnyRange(advisory.Ecosystem, version, advisory.Ranges) {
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
				Ecosystem:    advisory.Ecosystem,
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
				Ecosystem:    advisory.Ecosystem,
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
		currentVersion, hasPackage := scan.Packages[packageKey(advisory.Ecosystem, advisory.Package)]
		vulnerable := hasPackage && versionInAnyRange(advisory.Ecosystem, currentVersion, advisory.Ranges)

		switch {
		case vulnerable && currentExposure == nil:
			fixBy := computeFixBy(day, advisory.Severity)
			rec := ExposureHistoryRecord{
				DeploymentID: deploymentID,
				AdvisoryID:   advisory.AdvisoryID,
					Ecosystem:    advisory.Ecosystem,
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
					Ecosystem:    advisory.Ecosystem,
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

func versionInAnyRange(ecosystem, version string, ranges []RangeSpec) bool {
	for _, rg := range ranges {
		if versionInRange(ecosystem, version, rg) {
			return true
		}
	}
	return false
}

func versionInRange(ecosystem, version string, rg RangeSpec) bool {
	if rg.Introduced != nil && compareVersionsForEcosystem(ecosystem, version, *rg.Introduced) < 0 {
		return false
	}
	if rg.Fixed != nil && compareVersionsForEcosystem(ecosystem, version, *rg.Fixed) >= 0 {
		return false
	}
	return true
}

func isReleaseKnown(st *State, ecosystem, pkg, version string) bool {
	_, _, ok := findReleasedVersionText(st, ecosystem, pkg, version)
	return ok
}

func releasedVersionsSorted(st *State, ecosystem, pkg string) []string {
	versions := st.Releases[packageKey(ecosystem, pkg)]
	if versions == nil {
		return nil
	}
	out := make([]string, 0, len(versions))
	for v := range versions {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		cmp := compareVersionsForEcosystem(ecosystem, out[i], out[j])
		if cmp != 0 {
			return cmp < 0
		}
		return out[i] < out[j]
	})
	return out
}

type pkgRef struct {
	Ecosystem string
	Package   string
}

type plainVersion struct {
	major int64
	minor int64
	patch int64
}

type wrenVersion struct {
	plain      plainVersion
	prerelease []wrenIdentifier
}

type wrenIdentifier struct {
	raw       string
	numeric   bool
	numValue  int64
}

type heronVersion struct {
	epoch       int64
	release     []int64
	suffixKind  string
	suffixValue int64
}

type craneVersion struct {
	epoch    int64
	upstream string
	revision string
}

func isValidID(v string) bool {
	return idPattern.MatchString(v)
}

func isValidPackage(v string) bool {
	return packagePattern.MatchString(v)
}

func normalizeEcosystemInput(v string) string {
	if v == "" {
		return defaultEcosystem
	}
	return v
}

func normalizeEcosystemPtr(v *string) string {
	if v == nil {
		return defaultEcosystem
	}
	return normalizeEcosystemInput(*v)
}

func isValidEcosystem(v string) bool {
	switch v {
	case ecoPlain, ecoWren, ecoHeron, ecoCrane:
		return true
	default:
		return false
	}
}

func packageKey(ecosystem, pkg string) string {
	return ecosystem + storagePkgKeySeparator + pkg
}

func decodeOrDefaultPackageKey(raw string) (string, string) {
	parts := strings.SplitN(raw, storagePkgKeySeparator, 2)
	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		return parts[0], parts[1]
	}
	return defaultEcosystem, raw
}

func isValidVersionForEcosystem(ecosystem, version string) bool {
	if len(version) == 0 || len(version) > 64 {
		return false
	}
	switch ecosystem {
	case ecoPlain:
		_, ok := parsePlainVersion(version)
		return ok
	case ecoWren:
		_, ok := parseWrenVersion(version)
		return ok
	case ecoHeron:
		_, ok := parseHeronVersion(version)
		return ok
	case ecoCrane:
		_, ok := parseCraneVersion(version)
		return ok
	default:
		return false
	}
}

func compareVersionsForEcosystem(ecosystem, left, right string) int {
	switch ecosystem {
	case ecoPlain:
		lv, lok := parsePlainVersion(left)
		rv, rok := parsePlainVersion(right)
		if !lok || !rok {
			return strings.Compare(left, right)
		}
		return comparePlainVersion(lv, rv)
	case ecoWren:
		lv, lok := parseWrenVersion(left)
		rv, rok := parseWrenVersion(right)
		if !lok || !rok {
			return strings.Compare(left, right)
		}
		return compareWrenVersion(lv, rv)
	case ecoHeron:
		lv, lok := parseHeronVersion(left)
		rv, rok := parseHeronVersion(right)
		if !lok || !rok {
			return strings.Compare(left, right)
		}
		return compareHeronVersion(lv, rv)
	case ecoCrane:
		lv, lok := parseCraneVersion(left)
		rv, rok := parseCraneVersion(right)
		if !lok || !rok {
			return strings.Compare(left, right)
		}
		return compareCraneVersion(lv, rv)
	default:
		return strings.Compare(left, right)
	}
}

func parsePlainVersion(version string) (plainVersion, bool) {
	matches := plainVersionPattern.FindStringSubmatch(version)
	if matches == nil {
		return plainVersion{}, false
	}
	major, err := strconv.ParseInt(matches[1], 10, 64)
	if err != nil {
		return plainVersion{}, false
	}
	minor, err := strconv.ParseInt(matches[2], 10, 64)
	if err != nil {
		return plainVersion{}, false
	}
	patch, err := strconv.ParseInt(matches[3], 10, 64)
	if err != nil {
		return plainVersion{}, false
	}
	return plainVersion{major: major, minor: minor, patch: patch}, true
}

func comparePlainVersion(left, right plainVersion) int {
	if left.major != right.major {
		if left.major < right.major {
			return -1
		}
		return 1
	}
	if left.minor != right.minor {
		if left.minor < right.minor {
			return -1
		}
		return 1
	}
	if left.patch != right.patch {
		if left.patch < right.patch {
			return -1
		}
		return 1
	}
	return 0
}

func parseWrenVersion(version string) (wrenVersion, bool) {
	matches := wrenVersionPattern.FindStringSubmatch(version)
	if matches == nil {
		return wrenVersion{}, false
	}
	plain, ok := parsePlainVersion(matches[1] + "." + matches[2] + "." + matches[3])
	if !ok {
		return wrenVersion{}, false
	}
	result := wrenVersion{plain: plain, prerelease: []wrenIdentifier{}}
	if matches[4] != "" {
		parts := strings.Split(matches[4], ".")
		for _, part := range parts {
			if part == "" {
				return wrenVersion{}, false
			}
			id := wrenIdentifier{raw: part}
			if numericRunPattern.MatchString(part) {
				num, ok := parseSpecNumber(part)
				if !ok {
					return wrenVersion{}, false
				}
				id.numeric = true
				id.numValue = num
			}
			result.prerelease = append(result.prerelease, id)
		}
	}
	return result, true
}

func compareWrenVersion(left, right wrenVersion) int {
	if cmp := comparePlainVersion(left.plain, right.plain); cmp != 0 {
		return cmp
	}
	leftHasPre := len(left.prerelease) > 0
	rightHasPre := len(right.prerelease) > 0
	if !leftHasPre && rightHasPre {
		return 1
	}
	if leftHasPre && !rightHasPre {
		return -1
	}
	if !leftHasPre && !rightHasPre {
		return 0
	}
	limit := len(left.prerelease)
	if len(right.prerelease) < limit {
		limit = len(right.prerelease)
	}
	for i := 0; i < limit; i++ {
		li := left.prerelease[i]
		ri := right.prerelease[i]
		if li.numeric && ri.numeric {
			if li.numValue != ri.numValue {
				if li.numValue < ri.numValue {
					return -1
				}
				return 1
			}
			continue
		}
		if li.numeric != ri.numeric {
			if li.numeric {
				return 1
			}
			return -1
		}
		if li.raw != ri.raw {
			if li.raw < ri.raw {
				return -1
			}
			return 1
		}
	}
	if len(left.prerelease) == len(right.prerelease) {
		return 0
	}
	if len(left.prerelease) < len(right.prerelease) {
		return -1
	}
	return 1
}

func parseHeronVersion(version string) (heronVersion, bool) {
	matches := heronVersionPattern.FindStringSubmatch(version)
	if matches == nil {
		return heronVersion{}, false
	}
	epoch := int64(0)
	if matches[1] != "" {
		parsed, ok := parseSpecNumber(matches[1])
		if !ok {
			return heronVersion{}, false
		}
		epoch = parsed
	}
	releaseParts := strings.Split(matches[2], ".")
	if len(releaseParts) < 1 || len(releaseParts) > 5 {
		return heronVersion{}, false
	}
	release := make([]int64, 0, len(releaseParts))
	for _, part := range releaseParts {
		num, ok := parseSpecNumber(part)
		if !ok {
			return heronVersion{}, false
		}
		release = append(release, num)
	}

	kind := ""
	value := int64(0)
	if matches[3] != "" {
		kind = matches[3]
		num, ok := parseSpecNumber(matches[4])
		if !ok {
			return heronVersion{}, false
		}
		value = num
	}

	return heronVersion{epoch: epoch, release: release, suffixKind: kind, suffixValue: value}, true
}

func compareHeronVersion(left, right heronVersion) int {
	if left.epoch != right.epoch {
		if left.epoch < right.epoch {
			return -1
		}
		return 1
	}
	limit := len(left.release)
	if len(right.release) > limit {
		limit = len(right.release)
	}
	for i := 0; i < limit; i++ {
		lv := int64(0)
		rv := int64(0)
		if i < len(left.release) {
			lv = left.release[i]
		}
		if i < len(right.release) {
			rv = right.release[i]
		}
		if lv != rv {
			if lv < rv {
				return -1
			}
			return 1
		}
	}
	leftRank := heronSuffixRank(left.suffixKind)
	rightRank := heronSuffixRank(right.suffixKind)
	if leftRank != rightRank {
		if leftRank < rightRank {
			return -1
		}
		return 1
	}
	if left.suffixValue != right.suffixValue {
		if left.suffixValue < right.suffixValue {
			return -1
		}
		return 1
	}
	return 0
}

func heronSuffixRank(kind string) int {
	switch kind {
	case ".dev":
		return 0
	case "a":
		return 1
	case "b":
		return 2
	case "rc":
		return 3
	case "":
		return 4
	case ".post":
		return 5
	default:
		return 6
	}
}

func parseCraneVersion(version string) (craneVersion, bool) {
	matches := craneVersionPattern.FindStringSubmatch(version)
	if matches == nil {
		return craneVersion{}, false
	}
	epoch := int64(0)
	if matches[1] != "" {
		parsed, ok := parseSpecNumber(matches[1])
		if !ok {
			return craneVersion{}, false
		}
		epoch = parsed
	}
	upstream := matches[2]
	revision := matches[3]
	if revision == "" {
		revision = "0"
	}
	if !craneValidRun.MatchString(upstream) || !craneValidRun.MatchString(revision) {
		return craneVersion{}, false
	}
	if !validateCraneDigitRuns(upstream) || !validateCraneDigitRuns(revision) {
		return craneVersion{}, false
	}
	return craneVersion{epoch: epoch, upstream: upstream, revision: revision}, true
}

func validateCraneDigitRuns(value string) bool {
	run := 0
	for i := 0; i < len(value); i++ {
		if value[i] >= '0' && value[i] <= '9' {
			run++
			if run > 9 {
				return false
			}
			continue
		}
		run = 0
	}
	return true
}

func compareCraneVersion(left, right craneVersion) int {
	if left.epoch != right.epoch {
		if left.epoch < right.epoch {
			return -1
		}
		return 1
	}
	if cmp := compareCranePart(left.upstream, right.upstream); cmp != 0 {
		return cmp
	}
	return compareCranePart(left.revision, right.revision)
}

func compareCranePart(left, right string) int {
	li, ri := 0, 0
	for li < len(left) || ri < len(right) {
		leftNon, nextLi := readCraneNonDigitRun(left, li)
		rightNon, nextRi := readCraneNonDigitRun(right, ri)
		if cmp := compareCraneNonDigitRun(leftNon, rightNon); cmp != 0 {
			return cmp
		}
		li, ri = nextLi, nextRi

		leftDigit, nextLiDigits := readCraneDigitRun(left, li)
		rightDigit, nextRiDigits := readCraneDigitRun(right, ri)
		if cmp := compareCraneDigitRun(leftDigit, rightDigit); cmp != 0 {
			return cmp
		}
		li, ri = nextLiDigits, nextRiDigits
	}
	return 0
}

func readCraneNonDigitRun(value string, start int) (string, int) {
	idx := start
	for idx < len(value) && (value[idx] < '0' || value[idx] > '9') {
		idx++
	}
	return value[start:idx], idx
}

func readCraneDigitRun(value string, start int) (string, int) {
	idx := start
	for idx < len(value) && value[idx] >= '0' && value[idx] <= '9' {
		idx++
	}
	return value[start:idx], idx
}

func compareCraneNonDigitRun(left, right string) int {
	for i, j := 0, 0; ; {
		lc, lok := craneRunCharAt(left, i)
		rc, rok := craneRunCharAt(right, j)
		if !lok && !rok {
			return 0
		}
		if cmp := compareCraneRunChar(lc, lok, rc, rok); cmp != 0 {
			return cmp
		}
		if lok {
			i++
		}
		if rok {
			j++
		}
	}
}

func craneRunCharAt(value string, idx int) (byte, bool) {
	if idx >= len(value) {
		return 0, false
	}
	return value[idx], true
}

func compareCraneRunChar(left byte, leftOK bool, right byte, rightOK bool) int {
	leftRank := craneCharRank(left, leftOK)
	rightRank := craneCharRank(right, rightOK)
	if leftRank != rightRank {
		if leftRank < rightRank {
			return -1
		}
		return 1
	}
	if !leftOK && !rightOK {
		return 0
	}
	if leftRank == 2 { // letters compare as strings
		if left != right {
			if left < right {
				return -1
			}
			return 1
		}
		return 0
	}
	if left != right {
		if left < right {
			return -1
		}
		return 1
	}
	return 0
}

func craneCharRank(ch byte, ok bool) int {
	if !ok {
		return 1
	}
	if ch == '~' {
		return 0
	}
	if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') {
		return 2
	}
	if ch == '.' {
		return 3
	}
	if ch == '+' {
		return 4
	}
	return 5
}

func compareCraneDigitRun(left, right string) int {
	leftNorm := strings.TrimLeft(left, "0")
	rightNorm := strings.TrimLeft(right, "0")
	if leftNorm == "" {
		leftNorm = "0"
	}
	if rightNorm == "" {
		rightNorm = "0"
	}
	if len(leftNorm) != len(rightNorm) {
		if len(leftNorm) < len(rightNorm) {
			return -1
		}
		return 1
	}
	if leftNorm != rightNorm {
		if leftNorm < rightNorm {
			return -1
		}
		return 1
	}
	return 0
}

func parseSpecNumber(v string) (int64, bool) {
	if len(v) == 0 {
		return 0, false
	}
	if len(v) > 1 && strings.HasPrefix(v, "0") {
		return 0, false
	}
	if len(v) > 9 {
		return 0, false
	}
	num, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, false
	}
	return num, true
}

func findReleasedVersionText(st *State, ecosystem, pkg, version string) (string, int, bool) {
	versions := releasedVersionsSorted(st, ecosystem, pkg)
	for idx, releasedText := range versions {
		if compareVersionsForEcosystem(ecosystem, releasedText, version) == 0 {
			return releasedText, idx, true
		}
	}
	return "", -1, false
}

func isYankedAtDay(st *State, ecosystem, pkg, version string, day int) bool {
	if day < 0 {
		return false
	}
	yanked := st.Yanks[packageKey(ecosystem, pkg)]
	if yanked == nil {
		return false
	}
	for releasedText, yankedDay := range yanked {
		if compareVersionsForEcosystem(ecosystem, releasedText, version) == 0 && yankedDay <= day {
			return true
		}
	}
	return false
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
