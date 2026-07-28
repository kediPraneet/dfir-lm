"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import { Plus, FolderOpen, Upload, X, Send, Loader2, FileText, ExternalLink } from "lucide-react";
import { cn } from "@/lib/utils";
import { BackgroundRippleEffect } from "@/components/ui/background-ripple-effect";
import Sidebar, { Session } from "@/components/Sidebar";

const API = "http://localhost:8000";
const ACTIVE_KEY = "ey_active_job";

type Role = "user" | "assistant";

interface Msg {
  role: Role;
  content: string;
  downloadUrl?: string | null;
  fullDownloadUrl?: string | null;
  reportUrl?: string | null;
  fullReportUrl?: string | null;
  pending?: boolean;
}

/** Minimal inline formatter: **bold**, *italic*, and line breaks. */
function formatInline(text: string, keyBase: string): React.ReactNode[] {
  const nodes: React.ReactNode[] = [];
  const regex = /\*\*(.+?)\*\*|\*(.+?)\*/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let i = 0;
  while ((m = regex.exec(text)) !== null) {
    if (m.index > last) nodes.push(text.slice(last, m.index));
    if (m[1] !== undefined) nodes.push(<strong key={`${keyBase}-b${i}`}>{m[1]}</strong>);
    else nodes.push(<em key={`${keyBase}-i${i}`}>{m[2]}</em>);
    last = regex.lastIndex;
    i++;
  }
  if (last < text.length) nodes.push(text.slice(last));
  return nodes;
}

function MessageContent({ content }: { content: string }) {
  return (
    <div className="whitespace-pre-wrap text-sm leading-relaxed">
      {content.split("\n").map((line, idx) => (
        <React.Fragment key={idx}>
          {idx > 0 && <br />}
          {formatInline(line, `l${idx}`)}
        </React.Fragment>
      ))}
    </div>
  );
}

export default function ChatApp() {
  const [jobId, setJobId] = useState<string | null>(null);
  const [messages, setMessages] = useState<Msg[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [sessions, setSessions] = useState<Session[]>([]);

  // upload affordances (select stage)
  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState<"file" | "path" | null>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [dirPath, setDirPath] = useState("");
  const fileInputRef = useRef<HTMLInputElement>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: "smooth" });
  }, [messages]);

  const fetchSessions = useCallback(async () => {
    try {
      const res = await fetch(`${API}/api/jobs`);
      if (res.ok) setSessions((await res.json()).sessions || []);
    } catch {
      /* backend down — sidebar just stays empty */
    }
  }, []);

  const loadSession = useCallback(async (id: string) => {
    try {
      const res = await fetch(`${API}/api/jobs/${id}/messages`);
      if (!res.ok) throw new Error("not found");
      const data = await res.json();
      const msgs: Msg[] = (data.messages || []).map((m: { role: Role; content: string; meta?: { download?: boolean; download_full?: boolean; report?: boolean; report_level?: string | null } }) => ({
        role: m.role,
        content: m.content,
        downloadUrl: m.meta?.download ? `${API}/api/jobs/${id}/download` : null,
        fullDownloadUrl: m.meta?.download_full ? `${API}/api/jobs/${id}/download?full=1` : null,
        reportUrl: m.meta?.report
          ? `${API}/api/jobs/${id}/report${m.meta?.report_level ? `?level=${m.meta.report_level}` : ""}`
          : null,
        fullReportUrl: m.meta?.report && m.meta?.report_level ? `${API}/api/jobs/${id}/report` : null,
      }));
      setJobId(id);
      setMessages(msgs);
      setMode(null);
      setFiles([]);
      setDirPath("");
      setError("");
      localStorage.setItem(ACTIVE_KEY, id);
    } catch {
      localStorage.removeItem(ACTIVE_KEY);
    }
  }, []);

  const newChat = useCallback(() => {
    setJobId(null);
    setMessages([]);
    setMode(null);
    setFiles([]);
    setDirPath("");
    setInput("");
    setError("");
    setOpen(false);
    localStorage.removeItem(ACTIVE_KEY);
  }, []);

  // On mount: load the session list and resume the last-open one.
  useEffect(() => {
    fetchSessions();
    const saved = typeof window !== "undefined" ? localStorage.getItem(ACTIVE_KEY) : null;
    if (saved) loadSession(saved);
  }, [fetchSessions, loadSession]);

  const handleFiles = (selected: FileList | null) => {
    if (!selected) return;
    const evtx = Array.from(selected).filter((f) => f.name.toLowerCase().endsWith(".evtx"));
    if (evtx.length === 0) {
      setError("No .evtx files found. Please select valid Windows event log files.");
      return;
    }
    setFiles(evtx);
    setMode("file");
    setError("");
  };

  /** Create the job (upload) and enter the chat stage. */
  const createJob = async (): Promise<string | null> => {
    setError("");
    try {
      let res: Response;
      if (mode === "file") {
        const form = new FormData();
        files.forEach((f) => form.append("files", f));
        res = await fetch(`${API}/api/jobs`, { method: "POST", body: form });
      } else {
        res = await fetch(`${API}/api/jobs/from-directory`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ directory_path: dirPath.trim() }),
        });
      }
      if (!res.ok) throw new Error(await res.text());
      const data = await res.json();
      return data.job_id as string;
    } catch (e) {
      setError(e instanceof Error ? e.message : "Upload failed.");
      return null;
    }
  };

  const send = async () => {
    if (busy) return;
    const text = input.trim();
    if (!text) {
      // No prompt entered — nudge the analyst instead of erroring/blocking.
      setMessages((prev) => [
        ...prev,
        { role: "assistant", content: "Please put your request down and try again." },
      ]);
      return;
    }

    setBusy(true);
    setError("");

    // Ensure a job exists (first message uploads the selected files).
    let id = jobId;
    if (!id) {
      id = await createJob();
      if (!id) {
        setBusy(false);
        return;
      }
      setJobId(id);
      localStorage.setItem(ACTIVE_KEY, id);
    }

    setInput("");
    setMessages((prev) => [
      ...prev,
      { role: "user", content: text },
      { role: "assistant", content: "", pending: true },
    ]);

    try {
      const res = await fetch(`${API}/api/jobs/${id}/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: text }),
      });
      if (!res.ok) throw new Error(await res.text());
      const data = await res.json();
      setMessages((prev) => {
        const next = [...prev];
        next[next.length - 1] = {
          role: "assistant",
          content: data.content,
          downloadUrl: data.download_url ? `${API}${data.download_url}` : null,
          fullDownloadUrl: data.download_full_url ? `${API}${data.download_full_url}` : null,
          reportUrl: data.report_url ? `${API}${data.report_url}` : null,
          fullReportUrl: data.report_full_url ? `${API}${data.report_full_url}` : null,
        };
        return next;
      });
      fetchSessions(); // refresh sidebar (new session / updated title)
    } catch (e) {
      setMessages((prev) => prev.slice(0, -1)); // drop the pending bubble
      setError(e instanceof Error ? e.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  };

  // "Ready to act" — a session exists or files/path are selected. Deliberately
  // does NOT require prompt text, so an empty send can surface the nudge.
  const canSend =
    jobId !== null || (mode === "file" && files.length > 0) || (mode === "path" && dirPath.trim().length > 0);

  const started = jobId !== null || messages.length > 0;

  return (
    <div className="flex h-screen w-full overflow-hidden bg-neutral-950 text-neutral-100">
      <Sidebar sessions={sessions} activeJobId={jobId} onSelect={loadSession} onNew={newChat} />
      <main className="relative flex h-full flex-1 flex-col overflow-hidden">
      {/* Header / hero */}
      {!started ? (
        <div className="relative flex-1">
          <BackgroundRippleEffect rows={10} cols={28} cellSize={56} />
          <div className="relative z-10 flex h-full min-h-[50vh] flex-col items-center justify-center px-4 text-center">
            <h1 className="text-4xl font-bold tracking-tight text-neutral-100 md:text-6xl lg:text-7xl">
              EY-chatAgentX
            </h1>
            <p className="mt-4 max-w-lg text-base text-neutral-500 md:text-lg">
              Upload Windows event logs. Ask questions. Get instant threat intelligence.
            </p>
          </div>
        </div>
      ) : (
        <>
          <div className="border-b border-neutral-800 px-6 py-3">
            <span className="text-sm font-semibold text-neutral-200">EY-chatAgentX</span>
            {jobId && <span className="ml-3 text-xs text-neutral-600">Session {jobId.slice(0, 8)}…</span>}
          </div>
          {/* Message thread */}
          <div ref={scrollRef} className="flex-1 overflow-y-auto px-4 py-6">
            <div className="mx-auto flex max-w-3xl flex-col gap-4">
              {messages.map((m, i) => (
                <div key={i} className={cn("flex", m.role === "user" ? "justify-end" : "justify-start")}>
                  <div
                    className={cn(
                      "max-w-[85%] rounded-2xl px-4 py-3",
                      m.role === "user"
                        ? "bg-neutral-100 text-neutral-900"
                        : "border border-neutral-800 bg-neutral-900 text-neutral-200"
                    )}
                  >
                    {m.pending ? (
                      <div className="flex items-center gap-2 text-sm text-neutral-500">
                        <Loader2 className="h-4 w-4 animate-spin" /> Analyzing…
                      </div>
                    ) : (
                      <>
                        <MessageContent content={m.content} />
                        {(m.downloadUrl || m.reportUrl) && (
                          <div className="mt-3 flex flex-wrap gap-2">
                            {m.downloadUrl && (
                              <a
                                href={m.downloadUrl}
                                download
                                className="inline-flex items-center gap-1.5 rounded-lg bg-neutral-100 px-3 py-1.5 text-xs font-medium text-neutral-900 hover:bg-white"
                              >
                                <FileText className="h-3.5 w-3.5" /> {m.fullDownloadUrl ? "Download shown" : "Download CSV"}
                              </a>
                            )}
                            {m.fullDownloadUrl && (
                              <a
                                href={m.fullDownloadUrl}
                                download
                                className="inline-flex items-center gap-1.5 rounded-lg border border-neutral-600 px-3 py-1.5 text-xs font-medium text-neutral-300 hover:bg-neutral-800"
                              >
                                <FileText className="h-3.5 w-3.5" /> Download full timeline
                              </a>
                            )}
                            {m.reportUrl && (
                              <a
                                href={m.reportUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
                              >
                                <ExternalLink className="h-3.5 w-3.5" /> {m.fullReportUrl ? "View report (shown)" : "View Report"}
                              </a>
                            )}
                            {m.fullReportUrl && (
                              <a
                                href={m.fullReportUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1.5 rounded-lg border border-blue-700 px-3 py-1.5 text-xs font-medium text-blue-300 hover:bg-blue-950/40"
                              >
                                <ExternalLink className="h-3.5 w-3.5" /> View full report
                              </a>
                            )}
                          </div>
                        )}
                      </>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </>
      )}

      {/* Composer */}
      <div className="relative z-20 w-full px-4 pb-8 pt-4">
        <div className="relative mx-auto w-full max-w-3xl">
          {error && (
            <div className="mb-3 flex items-center justify-between rounded-lg border border-red-800 bg-red-950/50 px-4 py-2.5 text-sm text-red-400">
              <span className="truncate">{error}</span>
              <button onClick={() => setError("")}>
                <X className="h-4 w-4" />
              </button>
            </div>
          )}

          {/* Selected-files badges (before job starts) */}
          {!jobId && mode === "file" && files.length > 0 && (
            <div className="mb-2 flex flex-wrap gap-2">
              {files.map((f) => (
                <span
                  key={f.name}
                  className="inline-flex items-center gap-1.5 rounded-full border border-neutral-700 bg-neutral-900 px-3 py-1 text-xs text-neutral-300"
                >
                  <Upload className="h-3 w-3 text-neutral-500" />
                  {f.name}
                  <button
                    onClick={() => setFiles((prev) => prev.filter((x) => x.name !== f.name))}
                    className="ml-1 text-neutral-500 hover:text-red-400"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              ))}
            </div>
          )}

          <div className="flex items-center gap-2 rounded-2xl border border-neutral-700 bg-neutral-900/80 px-4 py-3 shadow-xl backdrop-blur-sm">
            {/* + upload menu (only before a job exists) */}
            {!jobId && (
              <div className="relative">
                <button
                  onClick={() => {
                    setOpen((o) => !o);
                    setError("");
                  }}
                  className={cn(
                    "flex h-8 w-8 items-center justify-center rounded-full border border-neutral-600 text-neutral-400 transition-all",
                    "hover:border-neutral-400 hover:bg-neutral-800 hover:text-neutral-200"
                  )}
                >
                  <Plus className={cn("h-4 w-4 transition-transform", open && "rotate-45")} />
                </button>
                {open && (
                  <div className="absolute bottom-12 left-0 z-50 w-64 overflow-hidden rounded-xl border border-neutral-700 bg-neutral-900 shadow-2xl">
                    <button
                      onClick={() => {
                        fileInputRef.current?.click();
                        setOpen(false);
                      }}
                      className="flex w-full items-center gap-3 px-4 py-3 text-sm text-neutral-300 hover:bg-neutral-800"
                    >
                      <Upload className="h-4 w-4 text-neutral-500" />
                      <div className="text-left">
                        <p className="font-medium">Upload .evtx files</p>
                        <p className="text-xs text-neutral-500">Pick files from your computer</p>
                      </div>
                    </button>
                    <div className="border-t border-neutral-800" />
                    <button
                      onClick={() => {
                        setMode("path");
                        setOpen(false);
                      }}
                      className="flex w-full items-center gap-3 px-4 py-3 text-sm text-neutral-300 hover:bg-neutral-800"
                    >
                      <FolderOpen className="h-4 w-4 text-neutral-500" />
                      <div className="text-left">
                        <p className="font-medium">Paste folder path</p>
                        <p className="text-xs text-neutral-500">Load all .evtx from a directory</p>
                      </div>
                    </button>
                  </div>
                )}
              </div>
            )}

            <input
              ref={fileInputRef}
              type="file"
              accept=".evtx"
              multiple
              className="hidden"
              onChange={(e) => handleFiles(e.target.files)}
            />

            {/* Folder path input (path mode, pre-job) */}
            {!jobId && mode === "path" ? (
              <div className="flex flex-1 flex-col gap-1">
                <input
                  autoFocus
                  value={dirPath}
                  onChange={(e) => setDirPath(e.target.value)}
                  placeholder="Folder path (e.g. /evtx/logs)"
                  className="w-full bg-transparent text-sm text-neutral-200 outline-none placeholder:text-neutral-600"
                />
                <input
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder="Describe what to find…"
                  className="w-full bg-transparent text-xs text-neutral-400 outline-none placeholder:text-neutral-700"
                  onKeyDown={(e) => e.key === "Enter" && canSend && send()}
                />
              </div>
            ) : (
              <input
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder={
                  jobId
                    ? "Ask a question or refine the scan…"
                    : files.length > 0
                    ? "Describe what to find, then press send…"
                    : "Click + to upload .evtx files or paste a folder path"
                }
                disabled={!jobId && files.length === 0 && mode !== "path"}
                className="flex-1 bg-transparent text-sm text-neutral-200 outline-none placeholder:text-neutral-600 disabled:cursor-default"
                onKeyDown={(e) => e.key === "Enter" && canSend && send()}
              />
            )}

            {busy ? (
              <div className="flex items-center gap-2 text-xs text-neutral-500">
                <Loader2 className="h-4 w-4 animate-spin" />
              </div>
            ) : (
              <button
                onClick={send}
                disabled={!canSend}
                className={cn(
                  "flex h-8 w-8 items-center justify-center rounded-full transition-all",
                  canSend ? "bg-neutral-100 text-neutral-900 hover:bg-white" : "cursor-not-allowed bg-neutral-800 text-neutral-600"
                )}
              >
                <Send className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          <p className="mt-2 text-center text-xs text-neutral-700">
            EY-chatAgentX · Windows event log analysis
          </p>
        </div>
      </div>
      </main>
    </div>
  );
}
