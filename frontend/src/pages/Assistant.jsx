import React, { useEffect, useState } from 'react';
import { Bot, Send, Trash2, Clock3 } from 'lucide-react';
import { del, get, post } from '../api.js';
import { Panel, Empty } from '../components/Panel.jsx';
export default function Assistant({caseId}) {
 const [question,setQuestion]=useState(''),[result,setResult]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[ollama,setOllama]=useState(false);
 const [history,setHistory]=useState([]),[historyLoading,setHistoryLoading]=useState(true),[historyError,setHistoryError]=useState(''),[deletingId,setDeletingId]=useState(null);
 useEffect(()=>{
  let active=true;
  setResult(null);setQuestion('');setHistoryLoading(true);setHistoryError('');
  get(`/api/investigate/history?case_id=${caseId}`)
   .then(items=>{if(active)setHistory(Array.isArray(items)?items:[]);})
   .catch(err=>{if(active)setHistoryError(err.message);})
   .finally(()=>{if(active)setHistoryLoading(false);});
  return ()=>{active=false;};
 },[caseId]);
 const refreshHistory=async()=>{
  try{const items=await get(`/api/investigate/history?case_id=${caseId}`);setHistory(Array.isArray(items)?items:[]);setHistoryError('');}
  catch(err){setHistoryError(err.message);}
 };
 const ask=async e=>{e.preventDefault();if(question.trim().length<2)return;setBusy(true);setError('');try{const response=await post('/api/investigate',{question,top_k:8,use_ollama:ollama,case_id:caseId});setResult({...response,citations:Array.isArray(response.citations)?response.citations:[],limitations:Array.isArray(response.limitations)?response.limitations:[]});await refreshHistory();}catch(err){setError(err.message);}finally{setBusy(false);}};
 const openSaved=item=>{
  setQuestion(item.question);
  setResult({
   question:item.question,query_category:'saved_history',answer:item.answer,mode:item.mode,
   grounding_status:item.mode,citations:Array.isArray(item.citations)?item.citations:[],
   cited_record_ids:(Array.isArray(item.citations)?item.citations:[]).map(c=>c.record_id),
   limitations:Array.isArray(item.limitations)?item.limitations:[]
  });
  setError('');
 };
 const deleteSaved=async(historyId)=>{
  setDeletingId(historyId);setHistoryError('');
  try{await del(`/api/investigate/history/${historyId}?case_id=${caseId}`);setHistory(items=>items.filter(item=>item.id!==historyId));}
  catch(err){setHistoryError(err.message);}
  finally{setDeletingId(null);}
 };
 const groundingStatus=result?.grounding_status||result?.mode||'evidence_only';
 const groundingLabel=groundingStatus==='ollama_grounded'?'Ollama grounded':groundingStatus==='ollama_fallback'?'Ollama fallback · evidence only':'Evidence only';
 return <div className="space-y-5">
  <Panel title="Saved Investigation History" subtitle={`Previous questions and cited answers for the selected case`}>
   {historyError&&<p role="alert" className="mb-3 text-sm text-rose-300">{historyError}</p>}
   {historyLoading?<div className="text-sm text-slate-500">Loading saved investigations…</div>:history.length===0?<Empty>No saved investigations for this case yet.</Empty>:<div className="max-h-64 space-y-2 overflow-y-auto pr-1">{history.map(item=><div key={item.id} className="flex items-start gap-2 rounded-xl border border-slate-800 bg-slate-900/50 p-3"><button onClick={()=>openSaved(item)} className="min-w-0 flex-1 text-left"><span className="block truncate text-sm font-medium text-slate-200">{item.question}</span><span className="mt-1 flex items-center gap-2 text-[11px] text-slate-500"><Clock3 size={12}/>{new Date(item.created_at).toLocaleString()} · {item.citations?.length||0} citations · {item.mode}</span></button><button disabled={deletingId===item.id} onClick={()=>deleteSaved(item.id)} className="rounded-lg p-2 text-slate-500 hover:bg-rose-500/10 hover:text-rose-300 disabled:opacity-40" aria-label={`Delete saved investigation: ${item.question}`} title="Delete saved investigation"><Trash2 size={15}/></button></div>)}</div>}
  </Panel>
  <Panel title="Evidence-grounded investigation" subtitle="Ask questions across the imported evidence corpus">
   <form onSubmit={ask}><textarea value={question} onChange={e=>setQuestion(e.target.value)} rows={3} placeholder="Example: Which records mention alex@example.com, and what timestamps are associated with them?" className="w-full resize-y rounded-xl border border-slate-700 bg-slate-950/60 p-4 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-cyan-400"/><div className="mt-3 flex flex-wrap items-center justify-between gap-3"><label className="flex items-center gap-2 text-xs text-slate-400"><input type="checkbox" checked={ollama} onChange={e=>setOllama(e.target.checked)} className="accent-cyan-400"/> Use optional local Ollama generation</label><button disabled={busy||question.trim().length<2} className="flex items-center gap-2 rounded-xl bg-cyan-400 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-300 disabled:cursor-not-allowed disabled:opacity-40"><Send size={15}/>{busy?'Retrieving…':'Investigate'}</button></div></form>
   {error&&<p className="mt-3 text-sm text-rose-300">{error}</p>}
  </Panel>
  {!result?<Panel title="How the RAG pipeline works" subtitle="The answer is grounded in your imported records"><div className="grid gap-3 md:grid-cols-4">{[['01','Query','Classify the investigation question'],['02','Retrieve','SQLite FTS5 with optional semantic ranking'],['03','Fuse','Reciprocal Rank Fusion when both sources are available'],['04','Ground','Evidence excerpts + citations']].map(x=><div key={x[0]} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4"><div className="text-xs text-cyan-300">{x[0]}</div><div className="mt-2 font-semibold">{x[1]}</div><div className="mt-1 text-xs text-slate-500">{x[2]}</div></div>)}</div><p className="mt-4 text-xs leading-5 text-slate-500">Corpus-summary questions use deterministic aggregation over all records in the selected case, not top-k search. Other questions use hybrid retrieval; if semantic dependencies or model weights are unavailable, keyword search remains active and the status is reported.</p></Panel>:<div className="space-y-5">
   <Panel title="Investigation result" subtitle={`Category: ${result.query_category} · Mode: ${result.mode} · ${result.citations.length} citation(s)`}><div className="whitespace-pre-wrap text-sm leading-7 text-slate-200">{result.answer}</div><div className="mt-4 flex flex-wrap items-center gap-2"><span className={`rounded-full border px-3 py-1 text-xs ${groundingStatus==='ollama_grounded'?'border-emerald-500/30 text-emerald-300':groundingStatus==='ollama_fallback'?'border-amber-500/30 text-amber-200':'border-cyan-500/30 text-cyan-200'}`}>{groundingLabel}</span>{Array.isArray(result.cited_record_ids)&&result.cited_record_ids.length>0&&<span className="text-xs text-slate-400">Cited record IDs: {result.cited_record_ids.map(id=>`#${id}`).join(', ')}</span>}</div>{result.retrieval_components&&<div className="mt-4 flex flex-wrap gap-2 text-xs"><span className="rounded-full border border-emerald-500/30 px-3 py-1 text-emerald-300">Keyword: {result.retrieval_components.keyword.status}</span><span className={`rounded-full border px-3 py-1 ${result.retrieval_components.semantic.status==='available'?'border-emerald-500/30 text-emerald-300':'border-amber-500/30 text-amber-200'}`}>Semantic: {result.retrieval_components.semantic.status}{result.retrieval_components.semantic.reason?` (${result.retrieval_components.semantic.reason})`:''}</span>{result.ollama_status&&<span className={`rounded-full border px-3 py-1 ${result.ollama_status.model_available?'border-emerald-500/30 text-emerald-300':'border-amber-500/30 text-amber-200'}`}>Ollama: {result.ollama_status.status}</span>}</div>}{result.analysis&&<div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">{[['Evidence files',result.analysis.total_evidence_files],['Extracted records',result.analysis.total_records],['Distinct entities',result.analysis.distinct_entities],['Missing timestamps',result.analysis.missing_timestamp_records]].map(([label,value])=><div key={label} className="rounded-lg border border-slate-800 bg-slate-900/50 p-3"><div className="text-xs text-slate-500">{label}</div><div className="mt-1 text-lg font-semibold text-cyan-200">{value}</div></div>)}</div>}{result.analysis?.event_type_distribution?.length>0&&<div className="mt-4"><div className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Event type totals (full case corpus)</div><div className="flex flex-wrap gap-2">{result.analysis.event_type_distribution.map(item=><span key={item.event_type} className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300">{item.event_type}: <b>{item.count}</b> · sample record(s) {item.supporting_citations.map(c=>`#${c.record_id}`).join(', ')||'none'}</span>)}</div></div>}{result.limitations?.length>0&&<div className="mt-5 rounded-xl border border-amber-500/20 bg-amber-500/[.06] p-4"><div className="mb-2 text-xs font-semibold uppercase tracking-wider text-amber-200">Limitations</div><ul className="list-disc space-y-1 pl-5 text-xs leading-5 text-slate-400">{result.limitations.map((l,i)=><li key={i}>{l}</li>)}</ul></div>}</Panel>
   <Panel title="Retrieved evidence" subtitle="Each excerpt is traceable to a source file and record"><div className="space-y-3">{result.citations.map((c,idx)=><div key={`${c.evidence_id}-${c.record_id}-${idx}`} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4"><div className="flex flex-wrap items-center justify-between gap-2"><div className="text-sm font-semibold text-cyan-200">Record #{c.record_id} · Evidence #{c.evidence_id}</div><div className="text-xs text-slate-500">{c.timestamp||'No timestamp extracted'}</div></div><div className="mt-1 text-xs text-slate-500">{c.filename} · {c.source_ref}</div><p className="mt-3 text-sm leading-6 text-slate-300">{c.excerpt}</p><div className="mt-3 truncate font-mono text-[10px] text-slate-600">SHA-256: {c.sha256}</div></div>)}</div></Panel>
  </div>}
 </div>;
}
