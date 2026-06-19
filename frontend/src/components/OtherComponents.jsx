import { useState, useEffect } from "react";

// ── Threat Actors ──────────────────────────────────────────────────────────────
export function ThreatActors({ token, api }) {
  const [actors, setActors] = useState([]);
  const [selected, setSelected] = useState(null);
  const hdrs = { Authorization: `Bearer ${token}` };

  useEffect(() => {
    fetch(`${api}/api/actors/`, { headers: hdrs }).then(r=>r.json()).then(setActors).catch(()=>{});
  }, []);

  const flags = { CN:"🇨🇳", RU:"🇷🇺", KP:"🇰🇵", IR:"🇮🇷", WESTERN:"🌐", IN:"🇮🇳" };
  const sevColor = s => s==="CRITICAL"?"#ff4757":s==="HIGH"?"#ffa502":"#00d4ff";

  return (
    <div style={{ height:"100%", display:"flex", overflow:"hidden" }}>
      {/* List */}
      <div style={{ width:460, borderRight:"1px solid #0e3a5a", overflowY:"auto", padding:16,
                     display:"flex", flexDirection:"column", gap:8 }}>
        <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:11, color:"#00d4ff",
                       letterSpacing:1, marginBottom:4 }}>TRACKED ACTORS ({actors.length})</div>
        {actors.map(a => (
          <div key={a.id} onClick={() => setSelected(a)}
            style={{ background: selected?.id===a.id ? "rgba(0,212,255,0.08)" : "#071522",
                     border:`1px solid ${selected?.id===a.id?"#00d4ff":"#0e3a5a"}`,
                     borderRadius:5, padding:"10px 14px", cursor:"pointer",
                     transition:"all 0.15s", borderLeft:`3px solid ${sevColor(a.severity)}` }}>
            <div style={{ display:"flex", justifyContent:"space-between", alignItems:"center" }}>
              <span style={{ fontWeight:700, color:"#00d4ff", fontSize:13 }}>{a.name}</span>
              <span style={{ fontSize:18 }}>{flags[a.origin_country]||"🌍"}</span>
            </div>
            <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginTop:2 }}>
              {(a.aliases||[]).slice(0,2).join(" · ")}
            </div>
            <div style={{ display:"flex", gap:8, marginTop:6, alignItems:"center" }}>
              <span style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, padding:"1px 6px",
                              background:`${sevColor(a.severity)}20`, color:sevColor(a.severity),
                              border:`1px solid ${sevColor(a.severity)}40`, borderRadius:2 }}>
                {a.severity}
              </span>
              {a.active_campaigns > 0 && (
                <span style={{ color:"#ff4757", fontSize:10, fontFamily:"'Share Tech Mono',monospace" }}>
                  ● {a.active_campaigns} active
                </span>
              )}
              <span style={{ color:"#3d7a9e", fontSize:10, marginLeft:"auto" }}>{a.motivation}</span>
            </div>
          </div>
        ))}
      </div>

      {/* Detail */}
      <div style={{ flex:1, overflowY:"auto", padding:20 }}>
        {selected ? (
          <div>
            <div style={{ display:"flex", alignItems:"center", gap:16, marginBottom:20 }}>
              <div>
                <div style={{ fontSize:24, fontWeight:800, color:"#00d4ff" }}>{selected.name}</div>
                <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:11, color:"#3d7a9e" }}>
                  {(selected.aliases||[]).join(" · ")}
                </div>
              </div>
              <div style={{ marginLeft:"auto", fontSize:40 }}>{flags[selected.origin_country]||"🌍"}</div>
            </div>

            {[["Origin", selected.origin_country], ["Motivation", selected.motivation],
              ["Active Since", selected.active_since], ["Active Campaigns", selected.active_campaigns]
            ].map(([k,v])=>(
              <div key={k} style={{ display:"flex", gap:16, padding:"8px 0",
                                    borderBottom:"1px solid rgba(14,58,90,0.4)" }}>
                <span style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:10, color:"#3d7a9e", minWidth:140 }}>{k}</span>
                <span style={{ fontSize:12, color:"#c8e6f5" }}>{String(v)}</span>
              </div>
            ))}

            {selected.description && (
              <div style={{ marginTop:16 }}>
                <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:8 }}>PROFILE</div>
                <p style={{ fontSize:12, color:"#7ab0cc", lineHeight:1.8 }}>{selected.description}</p>
              </div>
            )}

            {selected.techniques?.length > 0 && (
              <div style={{ marginTop:16 }}>
                <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:8 }}>
                  MITRE ATT&CK TECHNIQUES
                </div>
                <div style={{ display:"flex", flexWrap:"wrap", gap:4 }}>
                  {selected.techniques.map(t => <span key={t} className="chip">{t}</span>)}
                </div>
              </div>
            )}
          </div>
        ) : (
          <div style={{ display:"flex", alignItems:"center", justifyContent:"center", height:"100%",
                         color:"#3d7a9e", fontFamily:"'Share Tech Mono',monospace", fontSize:12 }}>
            SELECT AN ACTOR TO VIEW PROFILE
          </div>
        )}
      </div>
    </div>
  );
}

// ── MITRE ATT&CK ──────────────────────────────────────────────────────────────
export function MitreAttack({ token, api }) {
  const [coverage, setCoverage] = useState({ tactics:[], total_observations:0 });
  const [selected, setSelected] = useState(null);
  const hdrs = { Authorization: `Bearer ${token}` };

  useEffect(() => {
    fetch(`${api}/api/mitre/coverage`, { headers: hdrs }).then(r=>r.json()).then(setCoverage).catch(()=>{});
  }, []);

  const maxCount = Math.max(...coverage.tactics.map(t=>t.count||0), 1);

  return (
    <div style={{ height:"100%", overflowY:"auto", padding:16, display:"flex", flexDirection:"column", gap:14 }}>
      <div className="panel">
        <div className="panel-hdr">
          <span className="panel-title">🗺 MITRE ATT&CK Coverage</span>
          <span style={{ marginLeft:"auto", fontSize:10, color:"#3d7a9e" }}>
            {coverage.total_observations} observations · {coverage.tactics.length}/14 tactics
          </span>
        </div>
        <div style={{ padding:14 }}>
          <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fill,minmax(130px,1fr))", gap:8 }}>
            {coverage.tactics.map(t => {
              const pct = t.count / maxCount;
              const color = pct>0.7?"#ff4757":pct>0.4?"#ffa502":"#00d4ff";
              return (
                <div key={t.id} onClick={()=>setSelected(selected?.id===t.id?null:t)}
                  style={{ background: selected?.id===t.id?"rgba(0,212,255,0.08)":"#071522",
                           border:`1px solid ${selected?.id===t.id?"#00d4ff":"#0e3a5a"}`,
                           borderRadius:5, padding:"10px 12px", cursor:"pointer",
                           transition:"all 0.15s", position:"relative", overflow:"hidden" }}>
                  <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:3 }}>
                    {t.id}
                  </div>
                  <div style={{ fontSize:11, color:"#c8e6f5", fontWeight:600, lineHeight:1.3, marginBottom:6 }}>
                    {t.name}
                  </div>
                  <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:12, color, position:"absolute", top:8, right:10 }}>
                    {t.count}
                  </div>
                  <div style={{ height:2, background:"#040d14", borderRadius:1 }}>
                    <div style={{ height:"100%", borderRadius:1, background:color, width:`${pct*100}%` }}/>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {selected && (
        <div className="panel">
          <div className="panel-hdr">
            <span className="panel-title">{selected.id} — {selected.name}</span>
            <span style={{ marginLeft:"auto", fontSize:10, color:"#3d7a9e" }}>{selected.count} observations</span>
          </div>
          <div style={{ padding:14 }}>
            <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:8 }}>
              COMMON TECHNIQUES
            </div>
            <div style={{ display:"flex", flexWrap:"wrap", gap:4 }}>
              {(selected.techniques||[]).map(t=><span key={t} className="chip">{t}</span>)}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ── Sources ───────────────────────────────────────────────────────────────────
export function Sources({ token, api }) {
  const [sources, setSources] = useState([]);
  const [stats, setStats] = useState({});
  const [filter, setFilter] = useState("all");
  const hdrs = { Authorization: `Bearer ${token}` };

  useEffect(() => {
    fetch(`${api}/api/feeds/sources`, { headers: hdrs }).then(r=>r.json()).then(setSources).catch(()=>{});
    fetch(`${api}/api/feeds/stats`, { headers: hdrs }).then(r=>r.json()).then(setStats).catch(()=>{});
  }, []);

  const cats = ["all","malware","feeds","exploit","platform","darkweb","news"];
  const filtered = filter==="all" ? sources : sources.filter(s=>s.category===filter);
  const statusColor = s => s==="ok"?"#00ff88":s==="limited"?"#ffa502":"#ff4757";

  return (
    <div style={{ height:"100%", overflowY:"auto", padding:16, display:"flex", flexDirection:"column", gap:14 }}>
      <div style={{ display:"grid", gridTemplateColumns:"repeat(4,1fr)", gap:10 }}>
        {[["Total", stats.total||0, "#00d4ff"], ["Online", stats.online||0, "#00ff88"],
          ["Limited", stats.limited||0, "#ffa502"], ["Offline", stats.offline||0, "#ff4757"]].map(([l,v,c])=>(
          <div key={l} style={{ background:"#071522", border:`1px solid #0e3a5a`, borderRadius:5,
                                 padding:"10px 14px", borderBottom:`2px solid ${c}` }}>
            <div style={{ fontSize:10, color:"#3d7a9e", letterSpacing:1, textTransform:"uppercase" }}>{l}</div>
            <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:22, color:c, fontWeight:700 }}>{v}</div>
          </div>
        ))}
      </div>

      <div className="panel">
        <div className="panel-hdr"><span className="panel-title">🌐 Source Matrix</span></div>
        <div style={{ padding:14 }}>
          <div style={{ display:"flex", gap:6, marginBottom:14, flexWrap:"wrap" }}>
            {cats.map(c=>(
              <button key={c} onClick={()=>setFilter(c)}
                className={`vbtn ${filter===c?"vbtn-primary":""}`}
                style={{ fontSize:9, padding:"4px 10px",
                          color:filter===c?"#00d4ff":"#3d7a9e",
                          border:`1px solid ${filter===c?"#00d4ff":"#0e3a5a"}` }}>
                {c.toUpperCase()}
              </button>
            ))}
          </div>
          <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fill,minmax(160px,1fr))", gap:6 }}>
            {filtered.map(s=>(
              <div key={s.name} style={{ background:"#071522",
                                         border:`1px solid ${s.status==="ok"?"rgba(0,255,136,0.3)":"#0e3a5a"}`,
                                         borderRadius:4, padding:"8px 10px" }}>
                <div style={{ fontSize:11, fontWeight:700, color:"#c8e6f5", marginBottom:2 }}>{s.name}</div>
                <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:4 }}>
                  {s.category.toUpperCase()}
                </div>
                <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:statusColor(s.status) }}>
                  {s.status==="ok"?"● LIVE":s.status==="limited"?"◐ LIMITED":"✕ OFFLINE"}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

// ── Intel Blog ─────────────────────────────────────────────────────────────────
export function IntelBlog({ token, api }) {
  const [topic, setTopic] = useState("");
  const [style, setStyle] = useState("technical blog post");
  const [loading, setLoading] = useState(false);
  const [generated, setGenerated] = useState(null);
  const [posts, setPosts] = useState([]);
  const hdrs = { Authorization: `Bearer ${token}` };

  useEffect(() => {
    fetch(`${api}/api/blog/`, { headers: hdrs }).then(r=>r.json()).then(setPosts).catch(()=>{});
  }, []);

  const generate = async () => {
    if (!topic.trim()) return;
    setLoading(true);
    try {
      const r = await fetch(`${api}/api/predict/blog`, {
        method:"POST", headers:{...hdrs,"Content-Type":"application/json"},
        body: JSON.stringify({ topic, style })
      });
      setGenerated(await r.json());
      fetch(`${api}/api/blog/`, { headers: hdrs }).then(r=>r.json()).then(setPosts).catch(()=>{});
    } catch(e) { setGenerated({error:e.message}); }
    finally { setLoading(false); }
  };

  const sevColor = s => s==="CRITICAL"?"#ff4757":s==="HIGH"?"#ffa502":s==="MEDIUM"?"#00d4ff":"#00ff88";

  return (
    <div style={{ height:"100%", overflowY:"auto", padding:16, display:"flex", flexDirection:"column", gap:14 }}>
      <div className="panel">
        <div className="panel-hdr"><span className="panel-title">📰 Intel Blog Generator</span></div>
        <div style={{ padding:14 }}>
          <div style={{ display:"flex", gap:8, flexWrap:"wrap" }}>
            <input value={topic} onChange={e=>setTopic(e.target.value)}
              placeholder="Enter topic: malware family, actor name, CVE, sector threat..."
              style={{ flex:1, minWidth:200 }}/>
            <select value={style} onChange={e=>setStyle(e.target.value)}>
              {["technical blog post","executive summary","SOC playbook","incident report","threat brief"].map(s=>
                <option key={s}>{s}</option>)}
            </select>
            <button className="vbtn vbtn-primary" onClick={generate} disabled={loading||!topic.trim()}>
              {loading ? "GENERATING..." : "⚡ GENERATE"}
            </button>
          </div>
        </div>
      </div>

      {generated && !generated.error && (
        <div style={{ background:"#071522", border:`1px solid ${sevColor(generated.severity)}40`,
                       borderLeft:`3px solid ${sevColor(generated.severity)}`, borderRadius:5, padding:16 }}>
          <div style={{ color:sevColor(generated.severity), fontSize:10, fontFamily:"'Share Tech Mono',monospace",
                         letterSpacing:1, marginBottom:6 }}>
            [{generated.severity}] {generated.category}
          </div>
          <div style={{ fontSize:18, fontWeight:700, color:"#c8e6f5", marginBottom:8 }}>{generated.title}</div>
          <div style={{ fontSize:12, color:"#7ab0cc", lineHeight:1.7, marginBottom:12 }}>{generated.excerpt}</div>
          <div style={{ fontSize:11, color:"#7ab0cc", lineHeight:1.8, whiteSpace:"pre-wrap" }}>{generated.content}</div>
          {generated.tags?.length > 0 && (
            <div style={{ marginTop:10 }}>
              {generated.tags.map(t=><span key={t} className="ioc-tag orange">{t}</span>)}
            </div>
          )}
          {generated.iocs?.length > 0 && (
            <div style={{ marginTop:10 }}>
              <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:4 }}>EXTRACTED IOCs</div>
              {generated.iocs.slice(0,5).map((ioc,i)=>(
                <span key={i} className="ioc-tag red">{ioc.value}</span>
              ))}
            </div>
          )}
        </div>
      )}

      {posts.length > 0 && (
        <div className="panel">
          <div className="panel-hdr"><span className="panel-title">📋 Post History</span></div>
          <div style={{ padding:14, display:"flex", flexDirection:"column", gap:8 }}>
            {posts.slice(0,10).map(p=>(
              <div key={p.id} style={{ background:"#071522", border:"1px solid #0e3a5a", borderRadius:4, padding:12 }}>
                <div style={{ fontSize:12, fontWeight:700, color:"#00d4ff", marginBottom:4 }}>{p.title}</div>
                <div style={{ fontSize:11, color:"#7ab0cc" }}>{p.excerpt}</div>
                <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginTop:6 }}>
                  {p.created_at?.slice(0,16)} · {p.category} · {p.author}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

// ── Reports ───────────────────────────────────────────────────────────────────
export function Reports({ token, api }) {
  const [rtype, setRtype] = useState("Threat Actor Profile");
  const [target, setTarget] = useState("");
  const [format, setFormat] = useState("technical");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [reports, setReports] = useState([]);
  const hdrs = { Authorization: `Bearer ${token}` };

  useEffect(() => {
    fetch(`${api}/api/reports/`, { headers: hdrs }).then(r=>r.json()).then(setReports).catch(()=>{});
  }, []);

  const generate = async () => {
    if (!target.trim()) return;
    setLoading(true);
    try {
      const r = await fetch(`${api}/api/reports/generate`, {
        method:"POST", headers:{...hdrs,"Content-Type":"application/json"},
        body: JSON.stringify({ report_type:rtype, target, format })
      });
      const d = await r.json();
      setResult(d);
      fetch(`${api}/api/reports/`, { headers: hdrs }).then(r=>r.json()).then(setReports).catch(()=>{});
    } catch(e) { setResult({error:e.message}); }
    finally { setLoading(false); }
  };

  return (
    <div style={{ height:"100%", overflowY:"auto", padding:16, display:"flex", flexDirection:"column", gap:14 }}>
      <div className="panel">
        <div className="panel-hdr"><span className="panel-title">📄 Report Generator</span></div>
        <div style={{ padding:14 }}>
          <div style={{ display:"flex", gap:8, flexWrap:"wrap" }}>
            <select value={rtype} onChange={e=>setRtype(e.target.value)}>
              {["Threat Actor Profile","Campaign Analysis","Malware Deep-Dive",
                "Sector Threat Brief","Executive Summary","IOC Report","Vulnerability Advisory"].map(t=>
                <option key={t}>{t}</option>)}
            </select>
            <input value={target} onChange={e=>setTarget(e.target.value)}
              placeholder="Target name (actor, malware, CVE, sector...)"
              style={{ flex:1 }}/>
            <select value={format} onChange={e=>setFormat(e.target.value)}>
              {["technical","executive","soc-playbook"].map(f=><option key={f}>{f}</option>)}
            </select>
            <button className="vbtn vbtn-primary" onClick={generate} disabled={loading||!target.trim()}>
              {loading ? "GENERATING..." : "GENERATE"}
            </button>
          </div>
        </div>
      </div>

      {result?.content && (
        <div className="panel">
          <div className="panel-hdr">
            <span className="panel-title">{result.title}</span>
            <div style={{ marginLeft:"auto", display:"flex", gap:6 }}>
              <button className="vbtn vbtn-success" style={{ fontSize:10, padding:"4px 10px" }}>EXPORT</button>
            </div>
          </div>
          <div style={{ padding:16, fontFamily:"'Share Tech Mono',monospace", fontSize:11,
                         color:"#7ab0cc", lineHeight:1.8, whiteSpace:"pre-wrap" }}>
            {result.content}
          </div>
        </div>
      )}

      {reports.length > 0 && (
        <div className="panel">
          <div className="panel-hdr"><span className="panel-title">📋 Report History</span></div>
          <table className="vtable">
            <thead><tr><th>Title</th><th>Type</th><th>Created</th></tr></thead>
            <tbody>
              {reports.slice(0,15).map(r=>(
                <tr key={r.id}>
                  <td style={{ color:"#c8e6f5" }}>{r.title}</td>
                  <td>{r.report_type}</td>
                  <td style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:10, color:"#3d7a9e" }}>
                    {r.created_at?.slice(0,16)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export default ThreatActors;
