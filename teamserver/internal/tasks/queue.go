package tasks

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

const (
	TaskNop             = 0x00
	TaskShell           = 0x01
	TaskLoadModule      = 0x02
	TaskRunModule       = 0x03
	TaskUnloadModule    = 0x04
	TaskSetSleep        = 0x05
	TaskSetJitter       = 0x06
	TaskExit            = 0x07
	TaskSysinfo         = 0x08
	TaskSwitchTransport = 0x09
	TaskElevate         = 0x0A
	TaskUpload          = 0x0B
	TaskDownload        = 0x0C
	TaskScreenshot      = 0x0D
	TaskFileList        = 0x0E
	TaskPwd             = 0x0F
	TaskCd              = 0x10
	TaskDeploy          = 0x11

	ResultSuccess = 0x00
	ResultError   = 0x01

	// Caps so long-running teamservers don't bleed memory.
	maxHistory = 10000
	maxResults = 10000
)

type Task struct {
	ID       uint32    `json:"id"`
	AgentID  string    `json:"agent_id"`
	Type     uint32    `json:"type"`
	TypeName string    `json:"type_name"`
	Data     []byte    `json:"data,omitempty"`
	Created  time.Time `json:"created"`
	Status   string    `json:"status"` // pending, sent, completed, error
}

type Result struct {
	TaskID   uint32    `json:"task_id"`
	AgentID  string    `json:"agent_id"`
	Status   uint32    `json:"status"`
	Data     []byte    `json:"data,omitempty"`
	Received time.Time `json:"received"`
}

type Queue struct {
	pending  map[string][]*Task // agentID -> not-yet-delivered
	inflight map[string][]*Task // agentID -> delivered but not yet acked
	results  map[uint32]*Result // taskID -> result
	history  []*Task
	mu       sync.Mutex
	nextID   atomic.Uint32
}

func NewQueue() *Queue {
	q := &Queue{
		pending:  make(map[string][]*Task),
		inflight: make(map[string][]*Task),
		results:  make(map[uint32]*Result),
	}
	q.nextID.Store(1)
	return q
}

func (q *Queue) Add(agentID string, taskType uint32, data []byte) *Task {
	// Copy the data so a later caller mutation can't change what we ship on
	// the wire (TOCTOU between Add and Serialize).
	var dataCopy []byte
	if data != nil {
		dataCopy = make([]byte, len(data))
		copy(dataCopy, data)
	}

	t := &Task{
		ID:       q.nextID.Add(1) - 1,
		AgentID:  agentID,
		Type:     taskType,
		TypeName: taskTypeName(taskType),
		Data:     dataCopy,
		Created:  time.Now(),
		Status:   "pending",
	}

	q.mu.Lock()
	q.pending[agentID] = append(q.pending[agentID], t)
	q.history = append(q.history, t)
	if len(q.history) > maxHistory {
		// Drop the oldest entries in bulk.
		q.history = q.history[len(q.history)-maxHistory:]
	}
	q.mu.Unlock()
	return t
}

// Serialize returns the wire-format serialization of every outstanding task for
// an agent (both newly-queued and previously-delivered-but-unacked). Tasks move
// to the inflight list but are NOT discarded — if the response is dropped, the
// next beacon re-delivers them. StoreResult removes a task from inflight once
// its result arrives. The agent dedups by task_id so re-delivery is safe.
func (q *Queue) Serialize(agentID string, agentIDBytes []byte) []byte {
	q.mu.Lock()
	pending := q.pending[agentID]
	inflight := q.inflight[agentID]
	// Combine into one delivery batch.
	tasks := make([]*Task, 0, len(pending)+len(inflight))
	tasks = append(tasks, pending...)
	tasks = append(tasks, inflight...)
	q.pending[agentID] = nil
	q.inflight[agentID] = tasks
	for _, t := range tasks {
		t.Status = "sent"
	}
	q.mu.Unlock()

	if len(tasks) == 0 {
		return nil
	}

	var buf []byte
	for _, t := range tasks {
		hdr := make([]byte, 16+4+4+4)
		copy(hdr[:16], agentIDBytes)
		binary.LittleEndian.PutUint32(hdr[16:20], t.ID)
		binary.LittleEndian.PutUint32(hdr[20:24], t.Type)
		binary.LittleEndian.PutUint32(hdr[24:28], uint32(len(t.Data)))
		buf = append(buf, hdr...)
		buf = append(buf, t.Data...)
	}
	return buf
}

func (q *Queue) StoreResult(r *Result) {
	q.mu.Lock()
	defer q.mu.Unlock()
	r.Received = time.Now()

	// Cap the results map.
	if len(q.results) >= maxResults {
		// Evict the oldest result. We don't track order on results, so drop a
		// random-ish one (iterate). Cheap because this only fires at the cap.
		for k := range q.results {
			delete(q.results, k)
			break
		}
	}
	q.results[r.TaskID] = r

	// Update history status and remove from the agent's inflight list.
	for _, t := range q.history {
		if t.ID == r.TaskID {
			if r.Status == ResultSuccess {
				t.Status = "completed"
			} else {
				t.Status = "error"
			}
			break
		}
	}

	if list, ok := q.inflight[r.AgentID]; ok {
		for i, t := range list {
			if t.ID == r.TaskID {
				q.inflight[r.AgentID] = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(q.inflight[r.AgentID]) == 0 {
			delete(q.inflight, r.AgentID)
		}
	}
}

func (q *Queue) GetResult(taskID uint32) *Result {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.results[taskID]
}

func (q *Queue) History(agentID string) []*Task {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]*Task, 0)
	for _, t := range q.history {
		if t.AgentID == agentID {
			out = append(out, t)
		}
	}
	return out
}

func taskTypeName(t uint32) string {
	names := map[uint32]string{
		TaskNop:             "nop",
		TaskShell:           "shell",
		TaskLoadModule:      "load_module",
		TaskRunModule:       "run_module",
		TaskUnloadModule:    "unload_module",
		TaskSetSleep:        "set_sleep",
		TaskSetJitter:       "set_jitter",
		TaskExit:            "exit",
		TaskSysinfo:         "sysinfo",
		TaskSwitchTransport: "switch_transport",
		TaskElevate:         "elevate",
		TaskUpload:          "upload",
		TaskDownload:        "download",
		TaskScreenshot:      "screenshot",
		TaskFileList:        "file_list",
		TaskPwd:             "pwd",
		TaskCd:              "cd",
		TaskDeploy:          "deploy",
	}
	if n, ok := names[t]; ok {
		return n
	}
	return "unknown"
}
