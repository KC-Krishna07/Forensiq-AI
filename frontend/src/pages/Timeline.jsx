import React, { useEffect, useState } from 'react';
import { Clock3, RefreshCw, ChevronLeft, ChevronRight } from 'lucide-react';
import { get } from '../api.js';
import { Panel, Empty } from '../components/Panel.jsx';

const PAGE_SIZE = 100;
const toUtcBoundary = value => {
 const parsed = value ? new Date(value) : null;
 return parsed && !Number.isNaN(parsed.getTime()) ? parsed.toISOString() : '';
};

export default function Timeline({caseId}) {
 const [data,setData]=useState({items:[],total:0,missing_timestamp_count:0,filters:{event_types:[],record_types:[],sources:[]}}),[error,setError]=useState('');
 const [start,setStart]=useState(''),[end,setEnd]=useState(''),[query,setQuery]=useState('');
 const [eventType,setEventType]=useState(''),[recordType,setRecordType]=useState(''),[evidenceId,setEvidenceId]=useState('');
 const [includeUndated,setIncludeUndated]=useState(false),[offset,setOffset]=useState(0),[selected,setSelected]=useState(null);
 const load=async()=>{try{const params=new URLSearchParams({case_id:String(caseId),limit:String(PAGE_SIZE),offset:String(offset)});const normalizedStart=toUtcBoundary(start),normalizedEnd=toUtcBoundary(end);if(normalizedStart)params.set('start',normalizedStart);if(normalizedEnd)params.set('end',normalizedEnd);if(query.trim())params.set('q',query.trim());if(eventType)params.set('event_type',eventType);if(recordType)params.set('record_type',recordType);if(evidenceId)params.set('evidence_id',evidenceId);if(includeUndated)params.set('include_undated','true');const result=(await get(`/api/timeline?${params}`))||{};setData({items:Array.isArray(result.items)?result.items:[],total:Number.isFinite(result.total)?result.total:0,missing_timestamp_count:result.missing_timestamp_count??0,filters:{event_types:Array.isArray(result.filters?.event_types)?result.filters.event_types:[],record_types:Array.isArray(result.filters?.record_types)?result.filters.record_types:[],sources:Array.isArray(result.filters?.sources)?result.filters.sources:[]}});setError('');}catch(e){setError(e.message);}};
 useEffect(()=>{load();},[caseId,start,end,query,eventType,recordType,evidenceId,includeUndated,offset]);
 const resetOffset=setter=>value=>{setter(value);setOffset(0);setSelected(null);};
 const lastPage=Math.max(0,Math.ceil(data.total/PAGE_SIZE)-1);
 return <Panel title="Chronological event view" subtitle="Filter and inspect timestamped source records; missing or invalid timestamps are never inferred" action={<button onClick={load} className="rounded-lg border border-slate-700 p-2 text-slate-400" title="Refresh timeline"><RefreshCw size={15}/></button>}>
  <div className="mb-5 grid gap-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4 md:grid-cols-3 xl:grid-cols-7">
   <label className="text-xs text-slate-400">Keyword<input type="search" value={query} onChange={event=>resetOffset(setQuery)(event.target.value)} placeholder="Search content or source" className="mt-1 block w-full rounded-lg border border-slate-700 bg-slate-950 p-2 text-sm text-slate-200"/></label>
   <label className="text-xs text-slate-400">Record type<select value={recordType} onChange={event=>resetOffset(setRecordType)(event.target.value)} className="mt-1 block w-full rounded-lg border border-slate-700 bg-slate-950 p-2 text-sm text-slate-200"><option value="">All record types</option>{data.filters.record_types.map(type=><option key={type} value={type}>{type}</option>)}</select></label>
   <label className="text-xs text-slate-400">Evidence source<select value={evidenceId} onChange={event=>resetOffset(setEvidenceId)(event.target.value)} className="mt-1 block w-full rounded-lg border border-slate-700 bg-slate-950 p-2 text-sm text-slate-200"><option value="">All evidence files</option>{data.filters.sources.map(source=><option key={source.id} value={source.id}>{source.filename}</option>)}</select></label>
   <label className="text-xs text-slate-400">Start date/time<input type="datetime-local" value={start} onChange={event=>resetOffset(setStart)(event.target.value)} className="mt-1 block w-full rounded-lg border border-slate-700 bg-slate-950 p-2 text-sm text-slate-200"/></label>
   <label className="text-xs text-slate-400">End date/time<input type="datetime-local" value={end} onChange={event=>resetOffset(setEnd)(event.target.value)} className="mt-1 block w-full rounded-lg border border-slate-700 bg-slate-950 p-2 text-sm text-slate-200"/></label>
   <label className="text-xs text-slate-400">Event type<select value={eventType} onChange={event=>resetOffset(setEventType)(event.target.value)} className="mt-1 block w-full rounded-lg border border-slate-700 bg-slate-950 p-2 text-sm text-slate-200"><option value="">All event types</option>{data.filters.event_types.map(type=><option key={type} value={type}>{type}</option>)}</select></label>
   <label className="flex items-center gap-2 text-xs text-slate-400 xl:col-span-7"><input type="checkbox" checked={includeUndated} onChange={event=>resetOffset(setIncludeUndated)(event.target.checked)} className="accent-cyan-400"/> Include records with missing or invalid timestamps</label>
  </div>
  <p className="mb-3 rounded-lg border border-amber-500/20 bg-amber-500/[.05] p-3 text-xs text-amber-200">{data.missing_timestamp_count ?? 0} record(s) in this case lack a valid extracted timestamp.</p>
  {error&&<p className="mb-3 text-sm text-rose-300">{error}</p>}
  {data.order_warning&&<p className="mb-3 rounded-lg border border-amber-500/20 bg-amber-500/[.05] p-3 text-xs text-amber-200">{data.order_warning}</p>}
  {data.range_warning&&<p className="mb-3 rounded-lg border border-amber-500/20 bg-amber-500/[.05] p-3 text-xs text-amber-200">{data.range_warning}</p>}
  {!data.items.length&&!error?<Empty>No records match the selected timeline filters.</Empty>:<div className="relative ml-2 border-l border-slate-700 pl-6">
   {data.items.map(item=><div key={item.record_id} className="relative mb-5 last:mb-0"><span className={`absolute -left-[31px] top-1 h-2.5 w-2.5 rounded-full border-2 ${item.timestamp_status==='valid'?'border-cyan-300':'border-amber-300'} bg-[#111d30]`}/><div className={`text-xs font-medium ${item.timestamp_status==='valid'?'text-cyan-300':'text-amber-300'}`}>{item.timestamp_status==='valid'?item.timestamp:`${item.timestamp_status.toUpperCase()} TIMESTAMP`}</div>{item.timestamp_utc&&<div className="mt-1 text-[10px] text-slate-500">UTC: {item.timestamp_utc}</div>}<button onClick={()=>setSelected(selected?.record_id===item.record_id?null:item)} className="mt-1 w-full rounded-xl border border-slate-800 bg-slate-900/50 p-4 text-left hover:border-cyan-400/40"><div className="text-sm font-medium">{item.filename} · Record #{item.record_id}</div><div className="mt-1 text-xs text-slate-500">Evidence #{item.evidence_id} · {item.source_ref} · {item.event_type} · {item.record_type}</div><p className="mt-3 text-sm leading-6 text-slate-300">{selected?.record_id===item.record_id?item.content:item.summary}</p></button></div>)}
  </div>}
  <div className="mt-5 flex items-center justify-between border-t border-slate-800 pt-4 text-xs text-slate-500"><span>{data.total} matching record(s) · Page {Math.floor(offset/PAGE_SIZE)+1} of {Math.max(1,lastPage+1)}</span><div className="flex gap-2"><button disabled={offset===0} onClick={()=>setOffset(Math.max(0,offset-PAGE_SIZE))} className="rounded-lg border border-slate-700 p-2 disabled:opacity-40" aria-label="Previous page"><ChevronLeft size={15}/></button><button disabled={offset>=lastPage*PAGE_SIZE} onClick={()=>setOffset(offset+PAGE_SIZE)} className="rounded-lg border border-slate-700 p-2 disabled:opacity-40" aria-label="Next page"><ChevronRight size={15}/></button></div></div>
 </Panel>;
}
