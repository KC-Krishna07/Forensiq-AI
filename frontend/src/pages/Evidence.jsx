import React, { useEffect, useState } from 'react';
import { UploadCloud, FileText, RefreshCw, ShieldCheck, Trash2, Eye, Copy } from 'lucide-react';
import { get, post, upload, del } from '../api.js';
import { Panel, Empty } from '../components/Panel.jsx';

export default function Evidence({caseId,maxUploadBytes,refresh}) {
 const [items,setItems]=useState([]);
 const [busy,setBusy]=useState(false);
 const [message,setMessage]=useState('');
 const [error,setError]=useState('');
 const [verification,setVerification]=useState({});
 const [openRecordId,setOpenRecordId]=useState(null);
 const [records,setRecords]=useState({});
 const [recordLoading,setRecordLoading]=useState({});
 const [recordErrors,setRecordErrors]=useState({});
 const [digestVisible,setDigestVisible]=useState({});
 const [copiedDigest,setCopiedDigest]=useState({});

 const load=async()=>{try{setItems(await get(`/api/evidence?case_id=${caseId}`));setError('');}catch(e){setError(e.message);}};
 useEffect(()=>{setOpenRecordId(null);setRecords({});setRecordErrors({});setDigestVisible({});load();},[caseId]);

 const onFile=async e=>{
  const file=e.target.files?.[0];
  if(!file)return;
  if(maxUploadBytes&&file.size>maxUploadBytes){setError(`File exceeds the ${(maxUploadBytes/1024/1024).toFixed(0)} MiB upload limit.`);e.target.value='';return;}
  setBusy(true);setError('');setMessage('Importing and extracting records…');
  try{
   const result=await upload(file,caseId);
   if(result.extraction_status==='failed'){setError(`${result.filename} was preserved, but extraction failed: ${result.error}`);setMessage('');}
   else if(result.duplicate){setMessage(`${result.filename} is already indexed in this case; no duplicate records were added.`);}
   else{setMessage(`Imported ${result.filename}: ${result.records_imported} records. SHA-256 recorded.`);}
   await load();refresh?.(caseId);
  }catch(err){setError(err.message);setMessage('');}
  finally{setBusy(false);e.target.value='';}
 };
 const remove=async id=>{
  if(!confirm('Remove this evidence from the searchable index? The preserved source file will remain on disk.'))return;
  try{await del(`/api/evidence/${id}?case_id=${caseId}`);await load();refresh?.(caseId);}
  catch(e){setError(e.message);}
 };
 const verify=async id=>{
  setVerification(current=>({...current,[id]:{status:'checking'}}));
  try{
   const result=await post(`/api/evidence/${id}/verify?case_id=${caseId}`,{});
   const status=!result.file_exists?'file_missing':result.matches?'match':'mismatch';
   setVerification(current=>({...current,[id]:{...result,status}}));
  }catch(e){setVerification(current=>({...current,[id]:{status:'error',message:e.message}}));}
 };
 const loadRecords=async(id,offset=0,append=false)=>{
  setRecordLoading(current=>({...current,[id]:true}));
  setRecordErrors(current=>({...current,[id]:''}));
  try{
   const result=await get(`/api/evidence/${id}/records?case_id=${caseId}&limit=1000&offset=${offset}`);
   setRecords(current=>({...current,[id]:append?[...(current[id]||[]),...result]:result}));
  }catch(e){setRecordErrors(current=>({...current,[id]:e.message}));}
  finally{setRecordLoading(current=>({...current,[id]:false}));}
 };
 const toggleRecords=id=>{
  if(openRecordId===id){setOpenRecordId(null);return;}
  setOpenRecordId(id);
  if(!Object.prototype.hasOwnProperty.call(records,id))loadRecords(id);
 };
 const copyDigest=async file=>{
  setDigestVisible(current=>({...current,[file.id]:true}));
  try{
   await navigator.clipboard.writeText(file.sha256);
   setCopiedDigest(current=>({...current,[file.id]:true}));
   setTimeout(()=>setCopiedDigest(current=>({...current,[file.id]:false})),1800);
  }catch{
   setError('Clipboard access is unavailable. The full digest is displayed for manual copying.');
  }
 };

 return <div className="space-y-5">
  <Panel title="Import evidence" subtitle="Supported exports: PDF, TXT, CSV, JSON, XML, HTML and SQLite/DB">
   <label className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed ${busy?'border-cyan-400/50':'border-slate-700 hover:border-cyan-400/50'} bg-slate-900/50 px-5 py-10 text-center`}><UploadCloud size={30} className="mb-3 text-cyan-300"/><span className="font-medium">{busy?'Processing evidence…':'Choose an evidence file'}</span><span className="mt-1 text-xs text-slate-500">Files are processed locally; raw UFDR packages are not supported directly.</span><span className="mt-1 text-[10px] text-slate-600">Maximum size: {maxUploadBytes?(maxUploadBytes/1024/1024).toFixed(0):'100'} MiB</span><input type="file" className="hidden" accept=".pdf,.txt,.csv,.json,.xml,.html,.htm,.sqlite,.db" onChange={onFile} disabled={busy}/></label>
   {message&&<p className="mt-3 text-sm text-emerald-300">{message}</p>}{error&&<p className="mt-3 text-sm text-rose-300">{error}</p>}
  </Panel>
  <Panel title="Evidence inventory" subtitle={`${items.length} imported source file(s)`} action={<button onClick={load} className="rounded-lg border border-slate-700 p-2 text-slate-400 hover:text-white"><RefreshCw size={15}/></button>}>
   {items.length===0?<Empty>No evidence imported. Upload a supported export to start an investigation.</Empty>:<div className="overflow-x-auto"><table className="w-full min-w-[900px] text-left text-sm"><thead className="text-xs uppercase tracking-wider text-slate-500"><tr><th className="pb-3">Evidence</th><th className="pb-3">Records</th><th className="pb-3">Type / Size</th><th className="pb-3">Extraction</th><th className="pb-3">SHA-256</th><th className="pb-3">Actions / Integrity</th></tr></thead><tbody>{items.map(file=><React.Fragment key={file.id}>
    <tr className="border-t border-slate-800">
     <td className="py-4"><div className="flex items-center gap-2"><FileText size={16} className="text-cyan-300"/><div><div className="font-medium">{file.filename}</div><div className="text-xs text-slate-500">Evidence ID #{file.id}</div></div></div></td>
     <td>{file.record_count}</td>
     <td className="text-xs text-slate-400">{file.file_type} · {(file.size_bytes/1024).toFixed(1)} KB</td>
     <td className={file.extraction_status==='success'?'text-xs text-emerald-300':'text-xs text-rose-300'}>{file.extraction_status}{file.extraction_error&&<div className="mt-1 max-w-48 text-[10px] leading-4 text-rose-200">{file.extraction_error}</div>}</td>
     <td className="font-mono text-[10px] text-slate-500"><div>{file.sha256.slice(0,20)}…</div><button onClick={()=>setDigestVisible(current=>({...current,[file.id]:!current[file.id]}))} className="mt-1 text-cyan-300 hover:text-cyan-100">{digestVisible[file.id]?'Hide full digest':'View full digest'}</button>{digestVisible[file.id]&&<div className="mt-2 max-w-64 break-all text-[10px] text-slate-300">{file.sha256}</div>}</td>
     <td><div className="flex flex-wrap items-center gap-1"><button onClick={()=>toggleRecords(file.id)} title="Inspect extracted source records" className="flex items-center gap-1 rounded-lg px-2 py-2 text-xs text-slate-400 hover:bg-violet-500/10 hover:text-violet-300"><Eye size={14}/>{openRecordId===file.id?'Hide Records':'View Records'}</button><button onClick={()=>copyDigest(file)} title="Copy full SHA-256 digest" className="flex items-center gap-1 rounded-lg px-2 py-2 text-xs text-slate-400 hover:bg-cyan-500/10 hover:text-cyan-300"><Copy size={14}/>{copiedDigest[file.id]?'Copied':'Copy SHA-256'}</button><button onClick={()=>verify(file.id)} title="Recalculate and compare SHA-256" className="flex items-center gap-1 rounded-lg px-2 py-2 text-xs text-slate-400 hover:bg-cyan-500/10 hover:text-cyan-300"><ShieldCheck size={15}/>Verify</button><button onClick={()=>remove(file.id)} title="Remove from index; original retained" className="rounded-lg p-2 text-slate-500 hover:bg-rose-500/10 hover:text-rose-300"><Trash2 size={15}/></button></div>
      {verification[file.id]&&<div className={`mt-1 max-w-48 text-[10px] ${verification[file.id].status==='match'?'text-emerald-300':verification[file.id].status==='checking'?'text-cyan-300':'text-amber-300'}`}>{verification[file.id].status==='match'?'SHA-256 matches':verification[file.id].status==='mismatch'?'SHA-256 mismatch':verification[file.id].status==='file_missing'?'Preserved file is missing':verification[file.id].status==='checking'?'Checking SHA-256…':verification[file.id].message}</div>}
     </td>
    </tr>
    {openRecordId===file.id&&<tr className="border-t border-slate-800 bg-slate-950/40"><td colSpan={6} className="p-4">
     <div className="mb-3 flex flex-wrap items-center justify-between gap-2"><div className="text-sm font-semibold text-slate-200">Extracted records · {file.filename}</div>{digestVisible[file.id]&&<button onClick={()=>copyDigest(file)} className="text-xs text-cyan-300 hover:text-cyan-100">Copy displayed SHA-256</button>}</div>
     {recordErrors[file.id]&&<p className="mb-3 text-sm text-rose-300">{recordErrors[file.id]}</p>}
     {recordLoading[file.id]&&!records[file.id]?.length?<p className="text-sm text-slate-400">Loading records…</p>:records[file.id]?.length?<div className="space-y-3">{records[file.id].map(record=><article key={record.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-3"><div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs"><b className="text-cyan-200">Record #{record.id}</b><span className="text-slate-400">{record.record_type}</span>{record.event_type&&<span className="text-slate-500">{record.event_type}</span>}<span className="text-slate-500">{record.timestamp_utc||record.timestamp||'No extracted timestamp'}</span></div><div className="mt-1 text-[10px] text-slate-500">Source: {record.source_ref||'Unavailable'}</div><pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-words text-xs leading-5 text-slate-300">{record.content}</pre></article>)}
      {records[file.id].length<Number(file.record_count)&&<button disabled={recordLoading[file.id]} onClick={()=>loadRecords(file.id,records[file.id].length,true)} className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 disabled:opacity-50">{recordLoading[file.id]?'Loading…':'Load more records'}</button>}</div>:<Empty>No extracted records are available for this evidence file.</Empty>}
    </td></tr>}
   </React.Fragment>)}</tbody></table></div>}
  </Panel>
  <div className="flex gap-3 rounded-xl border border-emerald-500/20 bg-emerald-500/[.06] p-4 text-xs leading-5 text-slate-400"><ShieldCheck size={18} className="shrink-0 text-emerald-300"/><span>Each imported file receives a SHA-256 digest. This helps detect changes to the file but does not, by itself, prove authenticity or establish a legally valid chain of custody. The original file is retained in the local data/evidence directory.</span></div>
 </div>;
}
