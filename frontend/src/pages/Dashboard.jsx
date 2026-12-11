import React from 'react';
import { Archive, FileSearch, Clock3, Activity, ArrowRight, UploadCloud, Search, GitBranch } from 'lucide-react';
import { Panel, Stat, Empty } from '../components/Panel.jsx';
export default function Dashboard({caseId,stats,onNavigate,refresh}) {
 return <div className="space-y-6">
  <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
   <Stat label="Evidence files" value={stats?.evidence_files} icon={Archive}/>
   <Stat label="Extracted records" value={stats?.records} icon={FileSearch} accent="violet"/>
   <Stat label="Timestamped records" value={stats?.timestamped_records} icon={Clock3} accent="emerald"/>
   <Stat label="Audit events" value={stats?.audit_events} icon={Activity} accent="amber"/>
  </div>
  <div className="grid gap-5 xl:grid-cols-[1.35fr_1fr]">
   <Panel title="Investigation workflow" subtitle="A provenance-first workflow for evidence-led analysis">
    <div className="grid gap-3 sm:grid-cols-2">{[
     [UploadCloud,'01','Import evidence','Parse supported exports and preserve source hashes','evidence'],
     [Search,'02','Hybrid retrieval','Combine lexical and semantic search with RRF','assistant'],
     [Clock3,'03','Reconstruct timeline','Review timestamped events with source references','timeline'],
     [GitBranch,'04','Explore relationships','Inspect entities co-occurring in the same record','relationships']
    ].map(([Icon,n,title,desc,key])=><button key={n} onClick={()=>onNavigate(key)} className="group rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left hover:border-cyan-400/40"><div className="flex items-center justify-between"><span className="text-xs text-cyan-300">{n} / WORKFLOW</span><ArrowRight size={15} className="text-slate-600 group-hover:text-cyan-300"/></div><Icon className="my-4 text-slate-300" size={21}/><div className="font-semibold">{title}</div><p className="mt-1 text-xs leading-5 text-slate-500">{desc}</p></button>)}</div>
   </Panel>
   <Panel title="Recent evidence" subtitle={`Latest imported source files · Case #${caseId}`} action={<button onClick={()=>onNavigate('evidence')} className="text-xs text-cyan-300 hover:text-cyan-100">View all →</button>}>
    {stats?.recent_files?.length ? <div className="space-y-3">{stats.recent_files.map(f=><div key={f.id} className="flex items-start gap-3 border-b border-slate-800 pb-3 last:border-0"><div className="rounded-lg bg-slate-800 p-2 text-cyan-300"><Archive size={16}/></div><div className="min-w-0 flex-1"><div className="truncate text-sm font-medium">{f.filename}</div><div className="mt-1 text-xs text-slate-500">ID {f.id} · {(f.size_bytes/1024).toFixed(1)} KB</div><div className="mt-1 truncate font-mono text-[10px] text-slate-600">{f.sha256}</div></div></div>)}</div> : <Empty>Import your first evidence file to begin.</Empty>}
   </Panel>
  </div>
  <div className="rounded-2xl border border-cyan-400/20 bg-cyan-400/[.06] p-5"><div className="flex gap-3"><div className="rounded-xl bg-cyan-400/10 p-2 text-cyan-300"><Activity size={19}/></div><div><div className="font-semibold">Hybrid RAG is the core engine</div><p className="mt-1 max-w-3xl text-sm leading-6 text-slate-400">Investigation questions are answered by retrieving relevant imported records through SQLite FTS5 keyword search and Sentence Transformers + FAISS semantic search. Reciprocal Rank Fusion combines rankings; every returned excerpt includes evidence and source references.</p></div></div></div>
 </div>;
}
