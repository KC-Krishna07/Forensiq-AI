import React, { useEffect, useState } from 'react';
import { Activity, Archive, Bot, FileText, GitBranch, LayoutDashboard, ShieldCheck, Clock3, RefreshCw, Menu, X, Database, AlertTriangle, Plus, Sun, Moon, LogOut, UserRound } from 'lucide-react';
import Dashboard from './pages/Dashboard.jsx';
import Evidence from './pages/Evidence.jsx';
import Assistant from './pages/Assistant.jsx';
import Timeline from './pages/Timeline.jsx';
import Relationships from './pages/Relationships.jsx';
import Reports from './pages/Reports.jsx';
import Audit from './pages/Audit.jsx';
import Login from './pages/Login.jsx';
import { get, post, TOKEN_STORAGE_KEY } from './api.js';

class AppErrorBoundary extends React.Component {
  state = { error: null };

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error, info) {
    console.error('ForensiQ UI rendering failed:', error, info.componentStack);
  }

  render() {
    if (this.state.error) {
      const message = this.state.error instanceof Error
        ? this.state.error.message
        : String(this.state.error || 'Unexpected interface error.');
      return <main className="forensic-shell grid min-h-screen place-items-center p-6 text-slate-100">
        <section className="w-full max-w-lg rounded-2xl border border-rose-500/30 bg-slate-900 p-6 shadow-2xl">
          <h1 className="text-xl font-semibold">ForensiQ could not render this view</h1>
          <p className="mt-3 text-sm text-slate-400">{message}</p>
          <div className="mt-5 flex gap-3">
            <button type="button" onClick={() => this.setState({ error: null })} className="rounded-lg bg-amber-500 px-4 py-2 text-sm font-semibold text-slate-950">Try again</button>
            <button type="button" onClick={() => window.location.reload()} className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-200">Reload app</button>
          </div>
        </section>
      </main>;
    }
    return this.props.children;
  }
}

const nav = [
  ['Dashboard', LayoutDashboard, 'dashboard'], ['Evidence Manager', Archive, 'evidence'],
  ['Investigation Assistant', Bot, 'assistant'], ['Timeline Explorer', Clock3, 'timeline'],
  ['Relationship Explorer', GitBranch, 'relationships'], ['Report Generator', FileText, 'reports'],
  ['Audit Log', Activity, 'audit']
];
function AppContent() {
  const [page, setPage] = useState('dashboard');
  const [user, setUser] = useState(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [authError, setAuthError] = useState('');
  const [theme, setTheme] = useState(() => localStorage.getItem('forensiq_theme') === 'light' ? 'light' : 'dark');
  const [stats, setStats] = useState(null);
  const [cases, setCases] = useState([]);
  const [capabilities, setCapabilities] = useState(null);
  const [caseId, setCaseId] = useState(() => Number(localStorage.getItem('forensiq-case-id')) || 1);
  const [caseError, setCaseError] = useState('');
  const [online, setOnline] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [showCaseForm, setShowCaseForm] = useState(false);
  const [caseForm, setCaseForm] = useState({ case_number: '', name: '', description: '' });
  const [caseFormError, setCaseFormError] = useState('');
  const [creatingCase, setCreatingCase] = useState(false);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem('forensiq_theme', theme);
  }, [theme]);
  useEffect(() => {
    const handleUnauthorized = () => {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
      setUser(null);
      setPage('login');
      setAuthChecking(false);
      setAuthError('Your session expired or this account is no longer active. Sign in again.');
    };
    window.addEventListener('forensiq:unauthorized', handleUnauthorized);
    if (!localStorage.getItem(TOKEN_STORAGE_KEY)) {
      setAuthChecking(false);
      return () => window.removeEventListener('forensiq:unauthorized', handleUnauthorized);
    }
    let active = true;
    get('/api/auth/me')
      .then(profile => { if (active) setUser(profile); })
      .catch(() => { if (active) setUser(null); })
      .finally(() => { if (active) setAuthChecking(false); });
    return () => {
      active = false;
      window.removeEventListener('forensiq:unauthorized', handleUnauthorized);
    };
  }, []);
  const refresh = async (requestedCaseId = caseId) => {
    try {
      const [h, availableCases] = await Promise.all([get('/api/health'), get('/api/cases')]);
      const selectedCaseId = availableCases.some(item => item.id === requestedCaseId)
        ? requestedCaseId : availableCases[0]?.id;
      if (!selectedCaseId) throw new Error('No investigation case is available.');
      setCases(availableCases);
      setOnline(h.status === 'ok');
      setCapabilities(h);
      if (selectedCaseId !== requestedCaseId) setCaseId(selectedCaseId);
      const d = await get(`/api/dashboard?case_id=${selectedCaseId}`);
      setStats(d);
      setCaseError('');
    } catch (error) {
      setOnline(false);
      setCaseError(error.message);
    }
  };
  useEffect(() => {
    if (!user) return undefined;
    localStorage.setItem('forensiq-case-id', String(caseId));
    refresh(caseId);
    const id = setInterval(() => refresh(caseId), 12000);
    return () => clearInterval(id);
  }, [caseId, user?.id]);
  const addCase = async event => {
    event.preventDefault();
    if (!caseForm.case_number.trim() || !caseForm.name.trim()) {
      setCaseFormError('Case number and case name are required.');
      return;
    }
    setCreatingCase(true);
    setCaseFormError('');
    try {
      const created = await post('/api/cases', {
        case_number: caseForm.case_number.trim(),
        name: caseForm.name.trim(),
        description: caseForm.description.trim()
      });
      setShowCaseForm(false);
      setCaseForm({ case_number: '', name: '', description: '' });
      setCaseId(created.id);
      await refresh(created.id);
    } catch (error) {
      setCaseFormError(error.message);
    } finally {
      setCreatingCase(false);
    }
  };
  const logout = async () => {
    setAuthError('');
    try {
      await post('/api/auth/logout');
      localStorage.removeItem(TOKEN_STORAGE_KEY);
      setUser(null);
      setPage('login');
    } catch (error) {
      setAuthError(`Could not sign out: ${error.message}`);
    }
  };
  const toggleTheme = () => setTheme(current => current === 'dark' ? 'light' : 'dark');
  const themeToggle = <button onClick={toggleTheme} className="inline-flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800" aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}>
    {theme === 'dark' ? <Sun size={15}/> : <Moon size={15}/>}<span className="hidden sm:inline">{theme === 'dark' ? 'Archival Lab' : 'Obsidian Forensic'}</span>
  </button>;
  if (authChecking) return <div className="forensic-shell grid min-h-screen place-items-center text-sm text-slate-400">Checking investigator session…</div>;
  if (!user) return <div className="forensic-shell min-h-screen">
    <header className="flex h-16 items-center justify-between border-b border-slate-800 bg-slate-900/70 px-4 md:px-8">
      <div className="flex items-center gap-3"><div className="grid h-9 w-9 place-items-center rounded-xl bg-cyan-400 text-slate-950"><ShieldCheck size={21}/></div><div><div className="font-bold tracking-wide">ForensiQ <span className="text-cyan-300">AI</span></div><div className="text-[10px] uppercase tracking-[.22em] text-slate-500">{theme === 'dark' ? 'Obsidian Forensic' : 'Archival Lab'} workstation</div></div></div>
      {themeToggle}
    </header>
    {authError && <p role="status" className="mx-auto mt-4 max-w-xl px-4 text-sm text-amber-600">{authError}</p>}
    <Login onAuthenticated={profile => { setUser(profile); setAuthError(''); setPage('dashboard'); }}/>
  </div>;
  const pages = {
    dashboard: <Dashboard caseId={caseId} stats={stats} onNavigate={setPage} refresh={refresh}/>,
    evidence: <Evidence caseId={caseId} maxUploadBytes={capabilities?.max_upload_bytes} refresh={refresh}/>,
    assistant: <Assistant caseId={caseId}/>,
    timeline: <Timeline caseId={caseId}/>,
    relationships: <Relationships caseId={caseId}/>,
    reports: <Reports caseId={caseId}/>,
    audit: <Audit caseId={caseId}/>
  };
  return <div className="forensic-shell min-h-screen bg-[#0b1220] text-slate-100">
    <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-slate-800 bg-[#0d1728]/95 px-4 backdrop-blur md:px-7">
      <div className="flex items-center gap-3"><button className="rounded-lg p-2 hover:bg-slate-800 md:hidden" onClick={() => setMobileOpen(!mobileOpen)}>{mobileOpen ? <X/> : <Menu/>}</button><div className="grid h-9 w-9 place-items-center rounded-xl bg-cyan-400 text-slate-950"><ShieldCheck size={21}/></div><div><div className="font-bold tracking-wide">ForensiQ <span className="text-cyan-300">AI</span></div><div className="text-[10px] uppercase tracking-[.22em] text-slate-500">{theme === 'dark' ? 'Obsidian Forensic' : 'Archival Lab'} workstation</div></div></div>
      <div className="flex items-center gap-2 text-xs">
        <select value={caseId} onChange={event => setCaseId(Number(event.target.value))} aria-label="Active investigation case" className="max-w-40 rounded-lg border border-slate-700 bg-slate-900 px-2 py-2 text-slate-200">
          {cases.map(item => <option key={item.id} value={item.id}>{item.case_number} · {item.name}</option>)}
        </select>
        <button onClick={() => {setCaseFormError('');setShowCaseForm(true);}} className="rounded-lg border border-slate-700 p-2 text-slate-400 hover:text-white" title="Create investigation case"><Plus size={15}/></button>
        <span className={`h-2 w-2 rounded-full ${online ? 'bg-emerald-400' : 'bg-rose-400'}`}/>
        <span className="hidden text-slate-400 sm:inline">{online ? 'Local API connected' : 'API disconnected'}</span>
        {online&&<span title={`Keyword: ${capabilities?.retrieval?.keyword?.status||'unknown'} · Semantic: ${capabilities?.retrieval?.semantic?.status||'unknown'} · Ollama: ${capabilities?.ollama?.status||'unknown'}`} className="hidden rounded-full border border-slate-700 px-2 py-1 text-[10px] text-slate-400 lg:inline">FTS5 · Semantic {capabilities?.retrieval?.semantic?.status||'checking'} · Ollama {capabilities?.ollama?.status||'checking'}</span>}
        <button onClick={() => refresh(caseId)} className="rounded-lg border border-slate-700 p-2 text-slate-400 hover:text-white" title="Refresh status"><RefreshCw size={15}/></button>
        {themeToggle}
        <div className="hidden items-center gap-2 border-l border-slate-700 pl-3 sm:flex"><UserRound size={15} className="text-amber-500"/><span className="flex max-w-44 flex-col"><span className="truncate text-slate-200">{user.full_name}</span><span className="truncate text-[10px] text-slate-500">{user.email}</span></span></div>
        <button onClick={logout} className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2 py-2 text-slate-400 hover:text-white" title={`Sign out ${user.email}`}><LogOut size={15}/><span className="hidden lg:inline">Logout</span></button>
      </div>
    </header>
    <div className="mx-auto flex max-w-[1600px]">
      <aside className={`${mobileOpen ? 'fixed inset-y-16 left-0 z-20 flex w-72' : 'hidden'} w-64 shrink-0 flex-col border-r border-slate-800 bg-[#0d1728] p-4 md:sticky md:top-16 md:flex md:h-[calc(100vh-4rem)]`}>
        <div className="mb-3 px-3 text-[10px] font-semibold uppercase tracking-[.2em] text-slate-500">Investigation</div>
        <nav className="space-y-1">{nav.map(([label, Icon, key]) => <button key={key} onClick={() => {setPage(key); setMobileOpen(false);}} className={`flex w-full items-center gap-3 rounded-xl px-3 py-3 text-left text-sm transition ${page === key ? 'bg-cyan-400/10 font-semibold text-cyan-200 ring-1 ring-cyan-400/20' : 'text-slate-400 hover:bg-slate-800 hover:text-white'}`}><Icon size={17}/>{label}</button>)}</nav>
        <div className="mt-auto rounded-xl border border-slate-800 bg-slate-900/70 p-3"><div className="mb-2 flex items-center gap-2 text-xs font-semibold text-slate-300"><Database size={14} className="text-cyan-300"/> Local-first workspace</div><p className="text-[11px] leading-5 text-slate-500">Evidence remains on this machine. No cloud API key is required for core functionality.</p></div>
      </aside>
      <main className="min-w-0 flex-1 p-4 md:p-7">
        <div className="mb-6 flex flex-wrap items-end justify-between gap-3"><div><div className="text-xs font-medium uppercase tracking-[.2em] text-cyan-300">Forensic workspace / {nav.find(n => n[2] === page)?.[0]}</div><h1 className="mt-2 text-2xl font-semibold tracking-tight md:text-3xl">{nav.find(n => n[2] === page)?.[0]}</h1></div><div className="text-xs text-slate-500">Hybrid RAG · Evidence provenance · Local analysis</div></div>
        {!online && <div className="mb-5 flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-100"><AlertTriangle size={18} className="mt-0.5 shrink-0"/><div><b>Backend not connected.</b> Start the FastAPI server using the instructions in README.md, then refresh.</div></div>}
        {caseError && <div className="mb-5 text-sm text-rose-300">{caseError}</div>}
        {authError && <div role="alert" className="mb-5 text-sm text-amber-600">{authError}</div>}
        {pages[page]}
        <footer className="mt-10 border-t border-slate-800 pt-4 text-[11px] leading-5 text-slate-600">ForensiQ AI is an investigative aid. It does not establish authenticity, guilt, intent, or legal conclusions. Verify findings against preserved originals.</footer>
      </main>
    </div>
    {showCaseForm&&<div className="fixed inset-0 z-50 grid place-items-center bg-slate-950/80 p-4" role="presentation" onMouseDown={event=>{if(event.target===event.currentTarget)setShowCaseForm(false);}}>
      <form onSubmit={addCase} className="w-full max-w-lg rounded-2xl border border-slate-700 bg-[#111d30] p-5 shadow-2xl" role="dialog" aria-modal="true" aria-labelledby="new-case-title">
        <div className="mb-5 flex items-center justify-between"><div><h2 id="new-case-title" className="text-lg font-semibold">Create investigation case</h2><p className="mt-1 text-xs text-slate-500">A new local workspace for evidence and analysis.</p></div><button type="button" onClick={()=>setShowCaseForm(false)} className="rounded-lg p-2 text-slate-400 hover:bg-slate-800 hover:text-white" aria-label="Close"><X size={17}/></button></div>
        <div className="space-y-4">
          <label className="block text-xs text-slate-400">Case number<input autoFocus required value={caseForm.case_number} onChange={event=>setCaseForm({...caseForm,case_number:event.target.value})} maxLength={80} className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-200"/></label>
          <label className="block text-xs text-slate-400">Case name<input required value={caseForm.name} onChange={event=>setCaseForm({...caseForm,name:event.target.value})} maxLength={120} className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-200"/></label>
          <label className="block text-xs text-slate-400">Description<textarea value={caseForm.description} onChange={event=>setCaseForm({...caseForm,description:event.target.value})} maxLength={2000} rows={3} className="mt-1 w-full resize-y rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-200"/></label>
        </div>
        {caseFormError&&<p className="mt-3 text-sm text-rose-300">{caseFormError}</p>}
        <div className="mt-5 flex justify-end gap-2"><button type="button" onClick={()=>setShowCaseForm(false)} className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300">Cancel</button><button disabled={creatingCase} className="rounded-lg bg-cyan-400 px-4 py-2 text-sm font-semibold text-slate-950 disabled:opacity-50">{creatingCase?'Creating…':'Create case'}</button></div>
      </form>
    </div>}
  </div>;
}

export default function App() {
  return <AppErrorBoundary><AppContent /></AppErrorBoundary>;
}
