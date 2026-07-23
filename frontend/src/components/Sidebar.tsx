"use client";

import React from "react";
import { Plus, MessageSquare } from "lucide-react";
import { cn } from "@/lib/utils";

export interface Session {
  job_id: string;
  title: string;
  created_at: string;
  evtx_count: number;
  msg_count: number;
  status: string;
}

export default function Sidebar({
  sessions,
  activeJobId,
  onSelect,
  onNew,
}: {
  sessions: Session[];
  activeJobId: string | null;
  onSelect: (jobId: string) => void;
  onNew: () => void;
}) {
  return (
    <aside className="flex h-full w-64 shrink-0 flex-col border-r border-neutral-800 bg-neutral-900/40">
      <div className="p-3">
        <button
          onClick={onNew}
          className="flex w-full items-center gap-2 rounded-lg border border-neutral-700 px-3 py-2 text-sm font-medium text-neutral-200 transition-colors hover:bg-neutral-800"
        >
          <Plus className="h-4 w-4" /> New chat
        </button>
      </div>

      <div className="flex-1 overflow-y-auto px-2 pb-3">
        <p className="px-3 pb-1 pt-2 text-[10px] font-semibold uppercase tracking-wider text-neutral-600">
          Sessions
        </p>
        {sessions.length === 0 && (
          <p className="px-3 py-2 text-xs text-neutral-600">No sessions yet</p>
        )}
        {sessions.map((s) => (
          <button
            key={s.job_id}
            onClick={() => onSelect(s.job_id)}
            className={cn(
              "flex w-full items-start gap-2 rounded-lg px-3 py-2 text-left text-sm transition-colors",
              s.job_id === activeJobId
                ? "bg-neutral-800 text-neutral-100"
                : "text-neutral-400 hover:bg-neutral-800/60"
            )}
            title={s.title}
          >
            <MessageSquare className="mt-0.5 h-3.5 w-3.5 shrink-0 text-neutral-600" />
            <span className="truncate">{s.title}</span>
          </button>
        ))}
      </div>

      <div className="border-t border-neutral-800 px-4 py-3 text-xs text-neutral-600">
        EY-chatAgentX
      </div>
    </aside>
  );
}
