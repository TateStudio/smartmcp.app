import fs from "node:fs";
import path from "node:path";

export const TERMINAL_STATES = new Set([
  "COMPLETED",
  "PARTIAL",
  "FAILED",
  "CANCELED",
  "INTERRUPTED",
  "TIMED_OUT",
]);

function atomicWriteJson(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), "utf8");
  fs.renameSync(tmpPath, filePath);
}

function readJsonOrDefault(filePath, fallback) {
  if (!fs.existsSync(filePath)) return fallback;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    return parsed && typeof parsed === "object" ? parsed : fallback;
  } catch {
    return fallback;
  }
}

/**
 * Durable correlation ledger mapping SmartMCP jobs/runs to Antigravity
 * conversations and execution lifecycle states.
 *
 * Security invariants:
 * - Stores ZERO tokens, credentials, or raw prompt text.
 * - Maintains `active-conversations.json` so lifecycle hooks ONLY observe
 *   bridge-owned conversations and NEVER touch unrelated personal chats.
 */
export function createStateStore(stateDir, { maxRetainedJobs = 200 } = {}) {
  const root = path.resolve(stateDir);
  const ledgerPath = path.join(root, "jobs-ledger.json");
  const activeConvsPath = path.join(root, "active-conversations.json");
  const eventsDir = path.join(root, "events");

  fs.mkdirSync(root, { recursive: true });
  fs.mkdirSync(eventsDir, { recursive: true });

  const state = readJsonOrDefault(ledgerPath, {
    schemaVersion: 1,
    jobs: {},
    conversations: {},
  });
  if (!state.jobs || typeof state.jobs !== "object") state.jobs = {};
  if (!state.conversations || typeof state.conversations !== "object") state.conversations = {};

  const activeConversations = readJsonOrDefault(activeConvsPath, {
    schemaVersion: 1,
    conversations: {},
  });
  if (!activeConversations.conversations || typeof activeConversations.conversations !== "object") {
    activeConversations.conversations = {};
  }

  function pruneOldJobs() {
    const entries = Object.entries(state.jobs);
    if (entries.length <= maxRetainedJobs) return;
    entries.sort((a, b) => {
      const ta = Date.parse(a[1]?.updatedAt || a[1]?.startedAt || 0) || 0;
      const tb = Date.parse(b[1]?.updatedAt || b[1]?.startedAt || 0) || 0;
      return tb - ta;
    });
    const keep = new Set(entries.slice(0, maxRetainedJobs).map(([id]) => id));
    for (const [id, rec] of entries) {
      if (!keep.has(id) && TERMINAL_STATES.has(rec?.state)) {
        delete state.jobs[id];
      }
    }
  }

  function flushLedger() {
    pruneOldJobs();
    atomicWriteJson(ledgerPath, state);
  }

  function flushActiveConversations() {
    atomicWriteJson(activeConvsPath, activeConversations);
  }

  return {
    rootDir: root,
    ledgerPath,
    activeConvsPath,
    eventsDir,

    getJob(jobId) {
      return state.jobs[jobId] ? { ...state.jobs[jobId] } : null;
    },

    listJobs() {
      return Object.values(state.jobs).map((j) => ({ ...j }));
    },

    listNonTerminalJobs() {
      return Object.values(state.jobs)
        .filter((j) => j && !TERMINAL_STATES.has(j.state))
        .map((j) => ({ ...j }));
    },

    upsertJob(record) {
      const existing = state.jobs[record.jobId] || {};
      const now = new Date().toISOString();
      const history = Array.isArray(existing.transitions) ? [...existing.transitions] : [];
      if (record.state && record.state !== existing.state) {
        history.push({
          state: record.state,
          at: now,
          reason: record.transitionReason || null,
        });
      }
      const merged = {
        ...existing,
        ...record,
        transitions: history.slice(-30),
        startedAt: existing.startedAt || record.startedAt || now,
        updatedAt: now,
      };
      delete merged.transitionReason;
      // Never persist raw prompts or tokens in durable state
      delete merged.prompt;
      delete merged.token;
      delete merged.delegationToken;

      state.jobs[record.jobId] = merged;

      if (merged.conversationId) {
        const convRec = state.conversations[merged.conversationId] || {
          conversationId: merged.conversationId,
          projectId: merged.projectId || "",
          workspaceCwd: merged.workspaceCwd || "",
          jobIds: [],
          createdAt: now,
        };
        if (!convRec.jobIds.includes(merged.jobId)) {
          convRec.jobIds.push(merged.jobId);
        }
        convRec.lastJobId = merged.jobId;
        convRec.lastRunId = merged.runId || null;
        convRec.updatedAt = now;
        state.conversations[merged.conversationId] = convRec;
      }

      flushLedger();
      return { ...merged };
    },

    transitionJob(jobId, nextState, extra = {}) {
      return this.upsertJob({
        jobId,
        ...extra,
        state: nextState,
      });
    },

    isOwnedConversation(conversationId, { projectId = "" } = {}) {
      const rec = state.conversations[conversationId];
      if (!rec) return false;
      if (projectId && rec.projectId && rec.projectId !== projectId) return false;
      return true;
    },

    getConversationRecord(conversationId) {
      return state.conversations[conversationId]
        ? { ...state.conversations[conversationId] }
        : null;
    },

    registerActiveConversation(conversationId, meta) {
      activeConversations.conversations[conversationId] = {
        conversationId,
        jobId: meta.jobId,
        runId: meta.runId || null,
        projectId: meta.projectId || "",
        registeredAt: new Date().toISOString(),
      };
      flushActiveConversations();
    },

    unregisterActiveConversation(conversationId) {
      if (activeConversations.conversations[conversationId]) {
        delete activeConversations.conversations[conversationId];
        flushActiveConversations();
      }
    },

    readHookEvents(rootConversationId) {
      const file = path.join(eventsDir, `${rootConversationId}.jsonl`);
      if (!fs.existsSync(file)) return [];
      try {
        const lines = fs.readFileSync(file, "utf8").split(/\r?\n/).filter(Boolean);
        const out = [];
        for (const line of lines) {
          try {
            const parsed = JSON.parse(line);
            if (parsed && typeof parsed === "object") out.push(parsed);
          } catch {
            /* skip partial line being appended */
          }
        }
        return out;
      } catch {
        return [];
      }
    },
  };
}
