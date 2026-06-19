import { useState } from "react";

export default function Login({ onLogin, api }) {
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setErr(""); setLoading(true);
    try {
      const r = await fetch(`${api}/api/auth/login`, {
        method:"POST",
        headers:{"Content-Type":"application/json"},
        body: JSON.stringify({username:user, password:pass})
      });
      const d = await r.json();
      if (!r.ok) { setErr(d.detail || "Authentication failed"); return; }
      onLogin(d.token, {username:d.username, role:d.role});
    } catch(e) {
      setErr("Cannot connect to V Hunt server. Is it running?");
    } finally { setLoading(false); }
  };

  return (
    <div style={{ minHeight:"100vh", background:"#040d14", display:"flex",
                  alignItems:"center", justifyContent:"center",
                  backgroundImage:"linear-gradient(rgba(0,212,255,0.03) 1px,transparent 1px),linear-gradient(90deg,rgba(0,212,255,0.03) 1px,transparent 1px)",
                  backgroundSize:"40px 40px" }}>
      <div style={{ width:380, textAlign:"center" }}>
        <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:42,
                      color:"#00d4ff", letterSpacing:8, fontWeight:700,
                      textShadow:"0 0 40px rgba(0,212,255,0.4)", marginBottom:8 }}>
          V HUNT
        </div>
        <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:11,
                      color:"#3d7a9e", letterSpacing:2, marginBottom:40 }}>
          CYBER THREAT INTELLIGENCE FUSION PLATFORM
        </div>

        <form onSubmit={submit} style={{ background:"#0d2438", border:"1px solid #1a5a82",
                                         borderRadius:8, padding:32 }}>
          <div style={{ marginBottom:16 }}>
            <input value={user} onChange={e=>setUser(e.target.value)}
              placeholder="Username" required style={{ width:"100%", marginBottom:10 }}/>
            <input type="password" value={pass} onChange={e=>setPass(e.target.value)}
              placeholder="Password" required style={{ width:"100%" }}/>
          </div>
          {err && <div style={{ color:"#ff4757", fontSize:11, marginBottom:12,
                                 fontFamily:"'Share Tech Mono',monospace" }}>{err}</div>}
          <button type="submit" disabled={loading}
            className="vbtn vbtn-primary" style={{ width:"100%" }}>
            {loading ? "AUTHENTICATING..." : "ACCESS V HUNT"}
          </button>
          <div style={{ marginTop:16, fontSize:10, color:"#3d7a9e",
                         fontFamily:"'Share Tech Mono',monospace" }}>
            Default: admin / vhunt2025
          </div>
        </form>

        <div style={{ marginTop:20, fontSize:10, color:"#3d7a9e",
                       fontFamily:"'Share Tech Mono',monospace" }}>
          API: {api || "http://localhost:8000"}
        </div>
      </div>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Exo+2:wght@400;700&display=swap');
        * { box-sizing:border-box; margin:0; padding:0; }
        body { background:#040d14; }
        input { background:#071522; border:1px solid #0e3a5a; color:#c8e6f5; border-radius:4px;
                padding:10px 12px; outline:none; font-family:'Share Tech Mono',monospace; font-size:12px; }
        input:focus { border-color:#00d4ff; }
        .vbtn { padding:8px 14px; border-radius:4px; font-family:'Exo 2',sans-serif; font-size:12px;
                font-weight:700; letter-spacing:1px; text-transform:uppercase; cursor:pointer;
                border:1px solid; transition:all 0.15s; }
        .vbtn-primary { background:rgba(0,212,255,0.1); border-color:#00d4ff; color:#00d4ff; }
        .vbtn-primary:hover { background:rgba(0,212,255,0.2); }
        .vbtn-primary:disabled { opacity:0.5; cursor:not-allowed; }
      `}</style>
    </div>
  );
}
