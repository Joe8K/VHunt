import { useState, useEffect, useCallback } from "react";
import Dashboard from "./components/Dashboard";
import IOCHunter from "./components/IOCHunter";
import AIPredictorPage from "./components/AIPredictor";
import ThreatActors from "./components/ThreatActors";
import MitreAttack from "./components/MitreAttack";
import IntelBlog from "./components/IntelBlog";
import Reports from "./components/Reports";
import Sources from "./components/Sources";
import Login from "./components/Login";

const API = import.meta.env.VITE_API_URL || "";

const NAV = [
  { id: "dashboard", label: "Dashboard",    icon: "⚡" },
  { id: "ioc",       label: "IOC Hunt",     icon: "🔍" },
  { id: "predict",   label: "AI Predict",   icon: "🤖" },
  { id: "actors",    label: "Threat Actors",icon: "👤" },
  { id: "mitre",     label: "MITRE",        icon: "🗺" },
  { id: "blog",      label: "Intel Blog",   icon: "📰" },
  { id: "reports",   label: "Reports",      icon: "📄" },
  { id: "sources",   label: "Sources",      icon: "🌐" },
];

export { API };

export default function App() {
  const [page, setPage] = useState("dashboard");
  const [token, setToken] = useState(() => localStorage.getItem("vhunt_token"));
  const [user, setUser] = useState(null);
  const [clock, setClock] = useState("");
  const [tickerEvents, setTickerEvents] = useState([]);

  useEffect(() => {
    const iv = setInterval(() => {
      setClock(new Date().toUTCString().slice(17, 25) + " UTC");
    }, 1000);
    return () => clearInterval(iv);
  }, []);

  useEffect(() => {
    if (!token) return;
    fetch(`${API}/api/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((r) => r.json())
      .then((d) => setUser(d))
      .catch(() => { localStorage.removeItem("vhunt_token"); setToken(null); });
  }, [token]);

  useEffect(() => {
    if (!token) return;
    const load = () =>
      fetch(`${API}/api/feeds/live?limit=20`, {
        headers: { Authorization: `Bearer ${token}` },
      })
        .then((r) => r.json())
        .then(setTickerEvents)
        .catch(() => {});
    load();
    const iv = setInterval(load, 15000);
    return () => clearInterval(iv);
  }, [token]);

  const handleLogin = (tok, u) => {
    localStorage.setItem("vhunt_token", tok);
    setToken(tok);
    setUser(u);
  };

  const handleLogout = () => {
    localStorage.removeItem("vhunt_token");
    setToken(null);
    setUser(null);
  };

  if (!token) return <Login onLogin={handleLogin} api={API} />;

  const pageProps = { token, api: API };

  const pages = {
    dashboard: <Dashboard {...pageProps} />,
    ioc:       <IOCHunter {...pageProps} />,
    predict:   <AIPredictorPage {...pageProps} />,
    actors:    <ThreatActors {...pageProps} />,
    mitre:     <MitreAttack {...pageProps} />,
    blog:      <IntelBlog {...pageProps} />,
    reports:   <Reports {...pageProps} />,
    sources:   <Sources {...pageProps} />,
  };

  // Build ticker text from real events + fallback
  const tickerText = tickerEvents.length > 0
    ? tickerEvents.map(e => `[${e.severity||"INFO"}] ${e.source}: ${e.title}`).join("  ·  ")
    : "[LIVE] V Hunt CTI Platform operational · ThreatFox · MalwareBazaar · URLHaus · OTX feeds active";

  return (
    <div style={{ display:"flex", flexDirection:"column", height:"100vh",
                  background:"#040d14", color:"#c8e6f5",
                  fontFamily:"'Exo 2', 'Share Tech Mono', monospace" }}>

      {/* ── HEADER ── */}
      <header style={{
        display:"flex", alignItems:"center", gap:16,
        padding:"0 16px", height:54, flexShrink:0,
        background:"linear-gradient(90deg,#040d14,#071e30,#040d14)",
        borderBottom:"1px solid #1a5a82", position:"relative"
      }}>
        <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:20,
                      color:"#00d4ff", letterSpacing:5, fontWeight:700,
                      textShadow:"0 0 20px rgba(0,212,255,0.5)" }}>
          ⬡ V HUNT
        </div>
        <nav style={{ flex:1, display:"flex", justifyContent:"center", gap:4, flexWrap:"wrap" }}>
          {NAV.map(n => (
            <button key={n.id} onClick={() => setPage(n.id)}
              style={{
                background: page === n.id ? "rgba(0,212,255,0.12)" : "transparent",
                border: page === n.id ? "1px solid #00d4ff" : "1px solid transparent",
                borderRadius:4, padding:"5px 10px",
                color: page === n.id ? "#00d4ff" : "#7ab0cc",
                fontSize:11, fontWeight:600, letterSpacing:1,
                cursor:"pointer", textTransform:"uppercase",
                transition:"all 0.2s", fontFamily:"'Exo 2',sans-serif"
              }}>
              {n.icon} {n.label}
            </button>
          ))}
        </nav>
        <div style={{ display:"flex", alignItems:"center", gap:10 }}>
          <span style={{ width:8, height:8, borderRadius:"50%",
                         background:"#00ff88", boxShadow:"0 0 8px #00ff88",
                         animation:"pulse 2s infinite", display:"inline-block" }}/>
          <span style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:10, color:"#3d7a9e" }}>
            {user?.username} [{user?.role}]
          </span>
          <span style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:10,
                         padding:"2px 8px", border:"1px solid #ff4757",
                         color:"#ff4757", borderRadius:3, fontSize:10,
                         animation:"pulse 3s infinite" }}>
            THREAT: HIGH
          </span>
          <span style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:10, color:"#3d7a9e" }}>
            {clock}
          </span>
          <button onClick={handleLogout}
            style={{ background:"transparent", border:"1px solid #0e3a5a",
                     borderRadius:4, padding:"3px 8px", color:"#3d7a9e",
                     fontSize:10, cursor:"pointer" }}>
            LOGOUT
          </button>
        </div>
      </header>

      {/* ── PAGE ── */}
      <div style={{ flex:1, overflow:"hidden" }}>
        {pages[page] || pages.dashboard}
      </div>

      {/* ── TICKER ── */}
      <div style={{ background:"rgba(0,0,0,0.4)", borderTop:"1px solid #0e3a5a",
                    padding:"4px 0", overflow:"hidden", flexShrink:0, height:24 }}>
        <div style={{ display:"flex", whiteSpace:"nowrap",
                      animation:"ticker 60s linear infinite" }}>
          {[tickerText, tickerText].map((t, i) => (
            <span key={i} style={{ fontFamily:"'Share Tech Mono',monospace",
                                   fontSize:10, color:"#3d7a9e",
                                   paddingRight:80 }}>
              {t}
            </span>
          ))}
        </div>
      </div>

      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Exo+2:wght@300;400;600;700;800&display=swap');
        * { box-sizing: border-box; margin:0; padding:0; }
        body { background:#040d14; }
        @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:0.4} }
        @keyframes ticker { from{transform:translateX(100vw)} to{transform:translateX(-100%)} }
        ::-webkit-scrollbar { width:5px; height:5px; }
        ::-webkit-scrollbar-track { background:#040d14; }
        ::-webkit-scrollbar-thumb { background:#1a5a82; border-radius:3px; }
        ::-webkit-scrollbar-thumb:hover { background:#00d4ff; }
        input, textarea, select {
          background:#071522; border:1px solid #0e3a5a; color:#c8e6f5;
          border-radius:4px; padding:6px 10px; outline:none;
          font-family:'Share Tech Mono',monospace; font-size:12px;
        }
        input:focus, textarea:focus, select:focus { border-color:#00d4ff; }
        .vbtn {
          padding:6px 14px; border-radius:4px;
          font-family:'Exo 2',sans-serif; font-size:11px; font-weight:700;
          letter-spacing:1px; text-transform:uppercase;
          cursor:pointer; border:1px solid; transition:all 0.15s;
        }
        .vbtn-primary { background:rgba(0,212,255,0.1); border-color:#00d4ff; color:#00d4ff; }
        .vbtn-primary:hover { background:rgba(0,212,255,0.2); }
        .vbtn-danger { background:rgba(255,71,87,0.1); border-color:#ff4757; color:#ff4757; }
        .vbtn-success { background:rgba(0,255,136,0.1); border-color:#00ff88; color:#00ff88; }
        .vbtn-warning { background:rgba(255,165,2,0.1); border-color:#ffa502; color:#ffa502; }
        .vbtn-purple { background:rgba(155,89,182,0.1); border-color:#a55eea; color:#a55eea; }
        .panel {
          background:#0d2438; border:1px solid #0e3a5a; border-radius:6px;
          overflow:hidden; position:relative;
        }
        .panel-hdr {
          display:flex; align-items:center; gap:10px;
          padding:10px 14px; border-bottom:1px solid #0e3a5a;
          background:rgba(0,0,0,0.2);
        }
        .panel-title {
          font-family:'Share Tech Mono',monospace; font-size:11px;
          letter-spacing:1.5px; color:#00d4ff; text-transform:uppercase;
        }
        .sev-crit { background:rgba(255,71,87,0.2); color:#ff4757; border:1px solid rgba(255,71,87,0.3);
                    font-family:'Share Tech Mono',monospace; font-size:9px; padding:2px 6px; border-radius:2px; }
        .sev-high { background:rgba(255,165,2,0.2); color:#ffa502; border:1px solid rgba(255,165,2,0.3);
                    font-family:'Share Tech Mono',monospace; font-size:9px; padding:2px 6px; border-radius:2px; }
        .sev-med  { background:rgba(0,212,255,0.15); color:#00d4ff; border:1px solid rgba(0,212,255,0.3);
                    font-family:'Share Tech Mono',monospace; font-size:9px; padding:2px 6px; border-radius:2px; }
        .sev-low  { background:rgba(0,255,136,0.1); color:#00ff88; border:1px solid rgba(0,255,136,0.2);
                    font-family:'Share Tech Mono',monospace; font-size:9px; padding:2px 6px; border-radius:2px; }
        .vtable { width:100%; border-collapse:collapse; font-size:11px; }
        .vtable th { font-family:'Share Tech Mono',monospace; font-size:9px; letter-spacing:1.5px;
                     color:#3d7a9e; text-transform:uppercase; text-align:left;
                     padding:6px 8px; border-bottom:1px solid #0e3a5a; white-space:nowrap; }
        .vtable td { padding:6px 8px; border-bottom:1px solid rgba(14,58,90,0.5);
                     color:#7ab0cc; vertical-align:middle; }
        .vtable tr:hover td { background:rgba(0,212,255,0.04); }
        .vtable tr:last-child td { border-bottom:none; }
        .chip { font-family:'Share Tech Mono',monospace; font-size:10px; padding:3px 8px;
                border-radius:3px; background:rgba(0,212,255,0.08); color:#00d4ff;
                border:1px solid rgba(0,212,255,0.15); display:inline-block; margin:2px; }
        .ioc-tag { display:inline-flex; align-items:center; gap:4px;
                   font-family:'Share Tech Mono',monospace; font-size:10px;
                   background:rgba(0,212,255,0.08); color:#00d4ff;
                   border:1px solid rgba(0,212,255,0.2); border-radius:3px;
                   padding:2px 7px; margin:2px; }
        .ioc-tag.red { background:rgba(255,71,87,0.08); color:#ff4757; border-color:rgba(255,71,87,0.2); }
        .ioc-tag.orange { background:rgba(255,165,2,0.08); color:#ffa502; border-color:rgba(255,165,2,0.2); }
        .ioc-tag.green { background:rgba(0,255,136,0.08); color:#00ff88; border-color:rgba(0,255,136,0.2); }
        .ioc-tag.purple { background:rgba(155,89,182,0.08); color:#a55eea; border-color:rgba(155,89,182,0.2); }
      `}</style>
    </div>
  );
}
