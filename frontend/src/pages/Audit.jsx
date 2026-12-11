import React, { useEffect, useState } from 'react';
import { Activity, RefreshCw, Search } from 'lucide-react';
import { get } from '../api.js';
import { Panel, Empty } from '../components/Panel.jsx';

export default function Audit({caseId}) {
 const [items,setItems]=useState([]),[error,setError]=useState(''),[action,setAction]=useState(''),[search,setSearch]=useState('');
 const load=()=>get(`/api/audit?case_id=${caseId}${action?`&action=${encodeURIComponent(action)}`:''}`).then(setItems).catch(e=>setError(e.message));
 useEffect(()=>{load();},[caseId,action]);
 const actions=[...new Set(items.map(item=>item.action))].sort();
 const filtered=items.filter(item=>!search||`${item.action} ${item.details}`.toLowerCase().includes(search.toLowerCase()));
 return <Panel title="Audit activity" subtitle="Case-scoped recent application actions; investigation query text is not stored in audit details" action={<button onClick={load} className="rounded-lg border border-slate-700 p-2 text-slate-400" title="Refresh audit log"><RefreshCw size={15}/></button>}>
  <div className="mb-4 flex flex-wrap gap-3"><label className="relative min-w-56 flex-1"><Search size={14} className="absolute left-3 top-3 text-slate-500"/><input value={search} onChange={event=>setSearch(event.target.value)} placeholder="Filter audit details" className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-sm text-slate-200"/></label><select value={action} onChange={event=>setAction(event.target.value)} aria-label="Filter audit action" className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-300"><option value="">All actions</option>{actions.map(value=><option key={value} value={value}>{value}</option>)}</select></div>
  {error&&<p className="mb-3 text-sm text-rose-300">{error}</p>}{!filtered.length?<Empty>No audit events match the current filters.</Empty>:<div className="space-y-2">{filtered.map(item=><div key={item.id} className="flex gap-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4"><Activity size={16} className="mt-0.5 shrink-0 text-cyan-300"/><div className="min-w-0"><div className="flex flex-wrap gap-2 text-sm"><b>{item.action}</b><span className="text-xs text-slate-500">#{item.id}</span></div><p className="mt-1 break-words text-xs leading-5 text-slate-400">{item.details}</p><div className="mt-1 text-[10px] text-slate-600">{item.created_at}</div></div></div>)}</div>}
 </Panel>;
}
