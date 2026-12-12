package agents

import (
	"database/sql"
	"encoding/hex"
	"sync"
	"time"
	"unicode/utf16"

	_ "modernc.org/sqlite"
)

type Agent struct {
	ID         string    `json:"id"`
	Hostname   string    `json:"hostname"`
	Username   string    `json:"username"`
	Domain     string    `json:"domain"`
	OS         string    `json:"os"`
	Arch       string    `json:"arch"`
	PID        uint32    `json:"pid"`
	Integrity  uint32    `json:"integrity"`
	Transport  string    `json:"transport"`
	ExtIP      string    `json:"external_ip"`
	ImageName  string    `json:"image_name"`
	ParentPID  uint32    `json:"parent_pid"`
	Hollowed   bool      `json:"hollowed"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	Alive      bool      `json:"alive"`
}

type Store struct {
	db     *sql.DB
	agents map[string]*Agent
	mu     sync.RWMutex
}

func NewStore(dbPath string) (*Store, error) {
	// Serialize all SQLite access through a single connection. modernc's
	// driver returns SQLITE_BUSY / "database is locked" the moment two
	// HTTP handler goroutines write concurrently. One connection also makes
	// the in-memory map the source of truth for reads, so we never serve a
	// half-committed row.
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)

	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS agents (
		id TEXT PRIMARY KEY,
		hostname TEXT, username TEXT, domain TEXT,
		os TEXT, arch TEXT, pid INTEGER, integrity INTEGER,
		transport TEXT, external_ip TEXT,
		image_name TEXT, parent_pid INTEGER, hollowed INTEGER,
		first_seen DATETIME, last_seen DATETIME
	)`)
	if err != nil {
		db.Close()
		return nil, err
	}

	// Best-effort migration for databases created before the proof-of-
	// hollow fields were added. SQLite's ALTER TABLE ADD COLUMN has no
	// IF NOT EXISTS, so a "duplicate column" error on an already-migrated
	// DB is expected and silently ignored.
	for _, col := range []string{
		"image_name TEXT",
		"parent_pid INTEGER",
		"hollowed INTEGER",
	} {
		_, _ = db.Exec("ALTER TABLE agents ADD COLUMN " + col)
	}

	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		agent_id TEXT, event_type TEXT, data TEXT,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
	)`)
	if err != nil {
		db.Close()
		return nil, err
	}
	// Bound the events table. Without a cap, a long-running teamserver
	// can grow the events log to hundreds of MB — and the agents page
	// renders rows directly from SQLite. Cap at 100K rows with a
	// 1-event-write trigger that prunes the oldest 10K to amortise the
	// DELETE cost.
	_, _ = db.Exec(`CREATE TRIGGER IF NOT EXISTS events_cap AFTER INSERT ON events
		WHEN (SELECT COUNT(*) FROM events) > 100000
		BEGIN
			DELETE FROM events WHERE id IN (
				SELECT id FROM events ORDER BY id ASC LIMIT 10000
			);
		END`)

	return &Store{db: db, agents: make(map[string]*Agent)}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) DB() *sql.DB {
	return s.db
}

func (s *Store) Register(data []byte, remoteAddr string) (*Agent, error) {
	if len(data) < 16 {
		return nil, nil
	}

	id := hex.EncodeToString(data[:16])

	s.mu.Lock()
	defer s.mu.Unlock()

	// Parse CHECKIN_DATA fields once, before branching on new/existing
	// agent. Mirrors implant/include/prism.h byte-for-byte under
	// #pragma pack(push, 1):
	//   agent_id[16]    offset 0    (16 bytes)
	//   os_major        offset 16   (DWORD)
	//   os_minor        offset 20   (DWORD)
	//   os_build        offset 24   (DWORD)
	//   arch            offset 28   (DWORD, 0=x86, 1=x64)
	//   integrity       offset 32   (DWORD)
	//   pid             offset 36   (DWORD)
	//   hostname[16]    offset 40   (32 bytes, WCHAR UTF-16LE)
	//   username[256]   offset 72   (512 bytes)
	//   domain[256]     offset 584  (512 bytes)
	//   image_name[260] offset 1096 (520 bytes, WCHAR UTF-16LE)
	//   parent_pid      offset 1616 (DWORD)
	//   hollowed        offset 1620 (DWORD, 0/1)
	// Total: 1624 bytes. Fields past 1096 are the proof-of-hollow
	// additions — older implants that send the 1096-byte layout leave
	// them as zero values, which is fine.
	var (
		osMajor, osMinor, osBuild uint32
		arch, integrity, pid      uint32
		hostname, username, domain string
		imageName                 string
		parentPID                 uint32
		hollowed                  bool
	)
	if len(data) >= 40 {
		osMajor   = le32(data[16:20])
		osMinor   = le32(data[20:24])
		osBuild   = le32(data[24:28])
		arch      = le32(data[28:32])
		integrity = le32(data[32:36])
		pid       = le32(data[36:40])
	}
	if len(data) >= 1096 {
		hostname = decodeUTF16LE(data[40:72])
		username = decodeUTF16LE(data[72:584])
		domain   = decodeUTF16LE(data[584:1096])
	}
	if len(data) >= 1624 {
		imageName = decodeUTF16LE(data[1096:1616])
		parentPID = le32(data[1616:1620])
		hollowed  = le32(data[1620:1624]) != 0
	}

	if existing, ok := s.agents[id]; ok {
		existing.LastSeen = time.Now()
		existing.ExtIP = remoteAddr
		existing.Alive = true
		// Refresh proof-of-hollow fields on every checkin — a re-launch
		// into a different host (e.g. operator re-deployed) must surface
		// in the UI even though the agent_id is stable.
		existing.ImageName = imageName
		existing.ParentPID = parentPID
		existing.Hollowed = hollowed
		if _, err := s.db.Exec(
			"UPDATE agents SET last_seen=?, external_ip=?, image_name=?, parent_pid=?, hollowed=? WHERE id=?",
			existing.LastSeen, remoteAddr,
			existing.ImageName, existing.ParentPID, existing.Hollowed, id,
		); err != nil {
			// Log but don't fail — the in-memory state is already updated and
			// the operator can still operate. The DB will catch up next touch.
			s.db.Exec("INSERT INTO events (agent_id, event_type, data) VALUES (?, ?, ?)",
				id, "db_error", err.Error())
		}
		return cloneAgent(existing), nil
	}

	agent := &Agent{
		ID:        id,
		ExtIP:     remoteAddr,
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
		Alive:     true,
		Hostname:  hostname,
		Username:  username,
		Domain:    domain,
		OS:        formatOS(osMajor, osMinor, osBuild),
		Arch:      archLabel(arch),
		Integrity: integrity,
		PID:       pid,
		ImageName: imageName,
		ParentPID: parentPID,
		Hollowed:  hollowed,
	}

	s.agents[id] = agent

	if _, err := s.db.Exec(`INSERT INTO agents (
			id, hostname, username, domain, os, arch, pid, integrity,
			transport, external_ip, first_seen, last_seen,
			image_name, parent_pid, hollowed
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		agent.ID, agent.Hostname, agent.Username, agent.Domain,
		agent.OS, agent.Arch, agent.PID, agent.Integrity,
		agent.Transport, agent.ExtIP, agent.FirstSeen, agent.LastSeen,
		agent.ImageName, agent.ParentPID, agent.Hollowed); err != nil {
		s.db.Exec("INSERT INTO events (agent_id, event_type, data) VALUES (?, ?, ?)",
			id, "db_error", err.Error())
	}

	s.logEvent(id, "checkin", "initial checkin")
	return cloneAgent(agent), nil
}

func archLabel(arch uint32) string {
	if arch == 1 {
		return "x64"
	}
	return "x86"
}

// Get returns a deep copy so callers can read fields without racing a concurrent
// Register/Touch that mutates the canonical struct under the write lock.
func (s *Store) Get(id string) *Agent {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agents[id]
	if !ok {
		return nil
	}
	return cloneAgent(a)
}

func (s *Store) List() []*Agent {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := make([]*Agent, 0, len(s.agents))
	for _, a := range s.agents {
		list = append(list, cloneAgent(a))
	}
	return list
}

func (s *Store) Touch(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.agents[id]; ok {
		a.LastSeen = time.Now()
		a.Alive = true
		if _, err := s.db.Exec("UPDATE agents SET last_seen=?, external_ip=? WHERE id=?",
			a.LastSeen, a.ExtIP, id); err != nil {
			s.db.Exec("INSERT INTO events (agent_id, event_type, data) VALUES (?, ?, ?)",
				id, "db_error", err.Error())
		}
	}
}

func cloneAgent(a *Agent) *Agent {
	if a == nil {
		return nil
	}
	c := *a
	return &c
}

func (s *Store) logEvent(agentID, eventType, data string) {
	s.db.Exec("INSERT INTO events (agent_id, event_type, data) VALUES (?, ?, ?)",
		agentID, eventType, data)
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func decodeUTF16LE(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	for i, v := range u16 {
		if v == 0 {
			u16 = u16[:i]
			break
		}
	}
	return string(utf16.Decode(u16))
}

func formatOS(major, minor, build uint32) string {
	switch {
	case major == 10 && build >= 22000:
		return "Windows 11"
	case major == 10:
		return "Windows 10"
	case major == 6 && minor == 3:
		return "Windows 8.1"
	case major == 6 && minor == 1:
		return "Windows 7"
	default:
		return "Windows"
	}
}
