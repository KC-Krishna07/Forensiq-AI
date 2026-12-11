import React from 'react';
export function Panel({title, subtitle, action, children, className=''}) {
  return <section className={`rounded-2xl border border-slate-800 bg-[#111d30] ${className}`}><div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-5 py-4"><div><h2 className="font-semibold text-slate-100">{title}</h2>{subtitle && <p className="mt-1 text-xs text-slate-500">{subtitle}</p>}</div>{action}</div><div className="p-5">{children}</div></section>;
}
export function Stat({label,value,icon:Icon,accent='cyan'}) {
 const tones={cyan:'text-cyan-300 bg-cyan-400/10',violet:'text-violet-300 bg-violet-400/10',emerald:'text-emerald-300 bg-emerald-400/10',amber:'text-amber-300 bg-amber-400/10'};
 return <div className="rounded-2xl border border-slate-800 bg-[#111d30] p-5"><div className="flex items-center justify-between"><span className="text-sm text-slate-400">{label}</span><span className={`rounded-xl p-2 ${tones[accent]}`}><Icon size={18}/></span></div><div className="mt-3 text-3xl font-semibold tabular-nums">{value ?? '—'}</div></div>;
}
export function Empty({children='No data available yet.'}) { return <div className="rounded-xl border border-dashed border-slate-700 p-8 text-center text-sm text-slate-500">{children}</div>; }
