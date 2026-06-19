import { useState, useEffect } from "react";

// ── IOC Hunter ────────────────────────────────────────────────────────────────
export function IOCHunter({ token, api }) {
  const [q, setQ] = useState("");
  const [type, setType] = useState("auto");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [stats, setStats] = useState(null);
  const hdrs = { Authorization: `Bearer ${token}` };

  useEffect(() => {
    fetch(`${api}/api/ioc/stats`, { headers: hdrs }).then(r=>r.json()).then(setStats).catch(()=>{});
  }, []);

  const hunt = async (val) => {
    const value = val || q;
    if (!value.trim()) return;
    setLoading(true); setResult(null);
    try {
      const r = await fetch(`${api}/api/ioc/search?q=${encodeURIComponent(value)}&type=${type}`, { headers: hdrs });
      setResult(await r.json());
    } catch(e) { setResult({error: e.message}); }
    finally { setLoading(false); }
  };

  const quickhunt = (v) => { setQ(v); hunt(v); };

  const verdictColor = v => {
    v=(v||"").toUpperCase();
    return v==="MALICIOUS"?"#ff4757":v==="SUSPICIOUS"?"#ffa502":v==="CLEAN"?"#00ff88":"#7ab0cc";
  };

  const confBar = (val=0) => {
    const pct = Math.round(val);
    const color = pct>=80?"#ff4757":pct>=50?"#ffa502":"#00ff88";
    return (
      <div style={{ display:"flex", alignItems:"center", gap:8 }}>
        <div style={{ flex:1, height:4, background:"#071522", borderRadius:2 }}>
          <div style={{ height:"100%", borderRadius:2, background:color, width:`${pct}%` }}/>
        </div>
        <span style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:11, color, minWidth:35 }}>{pct}%</span>
      </div>
    );
  };

  return (
    <div style={{ height:"100%", overflowY:"auto", padding:16, display:"flex", flexDirection:"column", gap:14 }}>

      <div className="panel">
        <div className="panel-hdr"><span className="panel-title">🔍 IOC Hunter</span>
          <span style={{ marginLeft:"auto", fontSize:10, color:"#3d7a9e" }}>61 intelligence sources</span>
        </div>
        <div style={{ padding:14 }}>
          <div style={{ display:"flex", gap:8, marginBottom:12 }}>
            <input value={q} onChange={e=>setQ(e.target.value)}
              onKeyDown={e=>e.key==="Enter"&&hunt()}
              placeholder="Enter IP, domain, hash, URL, CVE..." style={{ flex:1 }}/>
            <select value={type} onChange={e=>setType(e.target.value)}>
              <option value="auto">Auto-detect</option>
              <option value="ip">IP Address</option>
              <option value="domain">Domain</option>
              <option value="sha256">SHA256 Hash</option>
              <option value="md5">MD5 Hash</option>
              <option value="url">URL</option>
              <option value="cve">CVE</option>
            </select>
            <button className="vbtn vbtn-primary" onClick={()=>hunt()} disabled={loading}>
              {loading ? "HUNTING..." : "⚡ HUNT"}
            </button>
          </div>
          <div style={{ display:"flex", gap:6, flexWrap:"wrap", alignItems:"center" }}>
            <span style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:10, color:"#3d7a9e" }}>Quick:</span>
            {["185.220.101.47","mal-update.ru","CVE-2025-7842"].map(v => (
              <span key={v} className="ioc-tag" style={{ cursor:"pointer" }} onClick={()=>quickhunt(v)}>{v}</span>
            ))}
          </div>
        </div>
      </div>

      {loading && (
        <div style={{ textAlign:"center", padding:40, color:"#00d4ff",
                       fontFamily:"'Share Tech Mono',monospace", fontSize:12 }}>
          Querying 61 sources...
        </div>
      )}

      {result && !result.error && (
        <div className="panel">
          <div style={{ borderLeft:`3px solid ${verdictColor(result.verdict)}`,
                         background:"#071522", padding:16 }}>
            <div style={{ display:"flex", justifyContent:"space-between", alignItems:"center", marginBottom:12 }}>
              <div>
                <span style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:16, color:"#00d4ff" }}>{result.value}</span>
                <span style={{ marginLeft:12, fontFamily:"'Share Tech Mono',monospace", fontSize:13,
                                fontWeight:700, color:verdictColor(result.verdict) }}>
                  {result.verdict}
                </span>
              </div>
              <span style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:24, fontWeight:700,
                              color:verdictColor(result.verdict) }}>
                {result.confidence||0}/100
              </span>
            </div>
            <div style={{ display:"grid", gridTemplateColumns:"repeat(3,1fr)", gap:10, marginBottom:14 }}>
              {[["Type", result.type?.toUpperCase()], ["Country", result.country||"Unknown"],
                ["ASN", result.asn||"Unknown"]].map(([k,v])=>(
                <div key={k}>
                  <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e" }}>{k}</div>
                  <div style={{ color:"#c8e6f5", fontSize:12, marginTop:2 }}>{v}</div>
                </div>
              ))}
            </div>
            <div style={{ marginBottom:10 }}>
              <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:4 }}>CONFIDENCE</div>
              {confBar(result.confidence||0)}
            </div>
            {result.tags?.length > 0 && (
              <div>
                <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:4 }}>TAGS</div>
                {result.tags.slice(0,10).map(t => <span key={t} className="ioc-tag orange">{t}</span>)}
              </div>
            )}
          </div>
          <div style={{ padding:"0 16px 16px" }}>
            <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e",
                           letterSpacing:1, padding:"10px 0 6px" }}>SOURCE RESULTS</div>
            <table className="vtable">
              <thead><tr><th>Source</th><th>Verdict</th><th>Details</th></tr></thead>
              <tbody>
                {(result.sources||[]).filter(s=>s.verdict&&s.verdict!=="n/a"&&s.verdict!=="no_key").map((s,i)=>{
                  const vc = s.verdict==="malicious"?"#ff4757":s.verdict==="suspicious"?"#ffa502":s.verdict==="vulnerability"?"#ffa502":"#00ff88";
                  return (
                    <tr key={i}>
                      <td style={{ fontWeight:700, color:"#00d4ff" }}>{s.source}</td>
                      <td style={{ color:vc, fontFamily:"'Share Tech Mono',monospace", fontSize:10 }}>
                        {(s.verdict||"").toUpperCase()}
                      </td>
                      <td style={{ fontSize:11 }}>
                        {s.malware_family||s.malware||""}
                        {s.cvss_score ? ` CVSS: ${s.cvss_score}` : ""}
                        {s.open_ports_count ? ` Ports: ${s.open_ports_count}` : ""}
                        {s.pulse_count ? ` Pulses: ${s.pulse_count}` : ""}
                        {s.malicious_count ? ` ${s.malicious_count}/${s.total_engines} engines` : ""}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {result?.error && (
        <div style={{ color:"#ff4757", padding:12, background:"rgba(255,71,87,0.1)",
                       borderRadius:5, fontFamily:"'Share Tech Mono',monospace", fontSize:11 }}>
          Error: {result.error}
        </div>
      )}

      {stats && (
        <div className="panel">
          <div className="panel-hdr"><span className="panel-title">📈 IOC Statistics</span></div>
          <div style={{ padding:14 }}>
            <table className="vtable">
              <thead><tr><th>Type</th><th>Total</th><th>Critical</th></tr></thead>
              <tbody>
                {Object.entries(stats.by_type||{}).map(([t,c])=>(
                  <tr key={t}>
                    <td style={{ textTransform:"capitalize" }}>{t}</td>
                    <td style={{ fontFamily:"'Share Tech Mono',monospace", color:"#00d4ff" }}>{c}</td>
                    <td style={{ fontFamily:"'Share Tech Mono',monospace", color:"#ff4757" }}>
                      {stats.by_severity?.CRITICAL||0}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
export default IOCHunter;
