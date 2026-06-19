import { useState, useEffect } from "react";

export default function AIPredictorPage({ token, api }) {
  const [seed, setSeed] = useState("");
  const [sector, setSector] = useState("All Sectors");
  const [attackType, setAttackType] = useState("All Attack Types");
  const [timeline, setTimeline] = useState("Next 30 days");
  const [count, setCount] = useState(3);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const hdrs = { Authorization: `Bearer ${token}` };

  useEffect(() => {
    fetch(`${api}/api/predict/history`, { headers: hdrs })
      .then(r=>r.json()).then(setHistory).catch(()=>{});
  }, []);

  const generate = async () => {
    if (!seed.trim()) return;
    setLoading(true); setResult(null);
    try {
      const r = await fetch(`${api}/api/predict/generate`, {
        method:"POST", headers:{...hdrs,"Content-Type":"application/json"},
        body: JSON.stringify({ seed_attack:seed, sector, attack_type:attackType,
                               timeline, num_predictions:count })
      });
      const d = await r.json();
      setResult(d);
      // Reload history
      fetch(`${api}/api/predict/history`, { headers: hdrs }).then(r=>r.json()).then(setHistory).catch(()=>{});
    } catch(e) { setResult({error:e.message}); }
    finally { setLoading(false); }
  };

  const confBar = (val=0, color="#a55eea") => {
    const pct = Math.round(val);
    return (
      <div style={{ display:"flex", alignItems:"center", gap:8 }}>
        <div style={{ flex:1, height:3, background:"#040d14", borderRadius:2 }}>
          <div style={{ height:"100%", borderRadius:2, background:color, width:`${pct}%`, transition:"width 0.5s" }}/>
        </div>
        <span style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:11, color, minWidth:35 }}>{pct}%</span>
      </div>
    );
  };

  const sevColor = s => s==="CRITICAL"?"#ff4757":s==="HIGH"?"#ffa502":"#00d4ff";

  return (
    <div style={{ height:"100%", overflowY:"auto", padding:16, display:"flex", flexDirection:"column", gap:14 }}>

      <div className="panel">
        <div className="panel-hdr">
          <span className="panel-title">🤖 AI Attack Pattern Predictor</span>
          <span style={{ marginLeft:"auto", fontSize:10, color:"#a55eea" }}>Powered by Claude AI</span>
        </div>
        <div style={{ padding:14 }}>
          <div style={{ fontSize:12, color:"#7ab0cc", lineHeight:1.7, marginBottom:14 }}>
            V Hunt's AI analyzes patterns from 61 sources and synthesizes{" "}
            <strong style={{ color:"#00d4ff" }}>never-seen attack scenarios</strong> — predicting future campaigns before they occur.
          </div>
          <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:10, marginBottom:12 }}>
            <div>
              <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:5 }}>
                SEED ATTACK PATTERN
              </div>
              <textarea value={seed} onChange={e=>setSeed(e.target.value)} rows={5}
                placeholder="Describe a known attack pattern, malware family, or campaign...&#10;&#10;Example: LockBit ransomware targeting healthcare via phishing, lateral movement using PsExec, data exfil before encryption"
                style={{ width:"100%", resize:"vertical" }}/>
            </div>
            <div style={{ display:"flex", flexDirection:"column", gap:8 }}>
              <div>
                <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:5 }}>TARGET SECTOR</div>
                <select value={sector} onChange={e=>setSector(e.target.value)} style={{ width:"100%" }}>
                  {["All Sectors","Healthcare","Finance / Banking","Critical Infrastructure",
                    "Government / Defense","Energy / Utilities","Technology / SaaS",
                    "Education","Supply Chain","OT / ICS / SCADA"].map(s=>
                    <option key={s}>{s}</option>)}
                </select>
              </div>
              <div>
                <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:5 }}>ATTACK CATEGORY</div>
                <select value={attackType} onChange={e=>setAttackType(e.target.value)} style={{ width:"100%" }}>
                  {["All Attack Types","Ransomware Evolution","Supply Chain Compromise",
                    "Zero-day Exploitation","AI-Assisted Phishing","Cloud Infrastructure Attack",
                    "OT/ICS Attack","Insider Threat","Crypto Theft"].map(s=>
                    <option key={s}>{s}</option>)}
                </select>
              </div>
              <div>
                <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:5 }}>PREDICTION HORIZON</div>
                <select value={timeline} onChange={e=>setTimeline(e.target.value)} style={{ width:"100%" }}>
                  {["Next 30 days","Next 90 days","Next 6 months","Immediate (72h)"].map(s=>
                    <option key={s}>{s}</option>)}
                </select>
              </div>
              <div>
                <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:5 }}>NUMBER OF PREDICTIONS</div>
                <select value={count} onChange={e=>setCount(parseInt(e.target.value))} style={{ width:"100%" }}>
                  {[1,2,3,5].map(n=><option key={n} value={n}>{n}</option>)}
                </select>
              </div>
            </div>
          </div>
          <button className="vbtn vbtn-purple" onClick={generate} disabled={loading||!seed.trim()}
            style={{ width:"100%" }}>
            {loading ? "⚡ CLAUDE AI SYNTHESIZING..." : "⚡ GENERATE NOVEL ATTACK PREDICTIONS"}
          </button>
        </div>
      </div>

      {loading && (
        <div style={{ textAlign:"center", padding:40, color:"#a55eea",
                       fontFamily:"'Share Tech Mono',monospace", fontSize:12,
                       animation:"pulse 1.5s infinite" }}>
          Analyzing seed pattern · Correlating 61 sources · Synthesizing novel attack vectors...
        </div>
      )}

      {result?.error && (
        <div style={{ color:"#ff4757", padding:12, background:"rgba(255,71,87,0.1)",
                       borderRadius:5, fontFamily:"'Share Tech Mono',monospace", fontSize:11 }}>
          {result.error}
        </div>
      )}

      {result?.predictions && result.predictions.map((pred, i) => (
        <div key={i} style={{ background:"#071522", border:"1px solid #0e3a5a",
                               borderLeft:"3px solid #a55eea", borderRadius:5, padding:16,
                               position:"relative" }}>
          <div style={{ position:"absolute", top:8, right:12,
                         fontFamily:"'Share Tech Mono',monospace", fontSize:8,
                         color:"#a55eea", letterSpacing:1.5 }}>AI PREDICTED</div>

          <div style={{ fontSize:15, fontWeight:700, color:"#c8e6f5", marginBottom:6 }}>{pred.title}</div>
          <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:10, color:"#3d7a9e", marginBottom:10 }}>
            Sector: {pred.sector} · Vector: {pred.attack_vector} · Timeline: {pred.timeline}
          </div>

          <div style={{ display:"flex", gap:6, marginBottom:10, flexWrap:"wrap" }}>
            <span style={{ padding:"2px 8px", borderRadius:3, fontSize:9,
                           background:`rgba(${sevColor(pred.severity).slice(1).match(/../g).map(h=>parseInt(h,16)).join(",")},0.15)`,
                           color:sevColor(pred.severity), border:`1px solid ${sevColor(pred.severity)}40`,
                           fontFamily:"'Share Tech Mono',monospace", letterSpacing:1 }}>
              {pred.severity}
            </span>
          </div>

          <p style={{ fontSize:12, color:"#7ab0cc", lineHeight:1.7, marginBottom:10 }}>{pred.description}</p>

          {pred.novel_elements && (
            <div style={{ background:"rgba(155,89,182,0.08)", border:"1px solid rgba(155,89,182,0.2)",
                           borderRadius:4, padding:"8px 12px", marginBottom:10 }}>
              <span style={{ color:"#a55eea", fontSize:10, fontWeight:700 }}>◆ Novel Element: </span>
              <span style={{ fontSize:11, color:"#7ab0cc" }}>{pred.novel_elements}</span>
            </div>
          )}

          <div style={{ display:"flex", flexWrap:"wrap", gap:4, marginBottom:10 }}>
            {(pred.mitre_techniques||[]).map(t => <span key={t} className="chip">{t}</span>)}
          </div>

          <div style={{ marginBottom:10 }}>
            <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:4 }}>
              CONFIDENCE SCORE
            </div>
            {confBar(pred.confidence||0)}
          </div>

          {pred.early_warning_indicators?.length > 0 && (
            <div style={{ marginBottom:8 }}>
              <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#ffa502", marginBottom:4 }}>
                ⚡ EARLY WARNING INDICATORS
              </div>
              {pred.early_warning_indicators.slice(0,3).map((ind,j)=>(
                <div key={j} style={{ fontSize:11, color:"#7ab0cc", marginBottom:3 }}>· {ind}</div>
              ))}
            </div>
          )}

          {pred.recommended_mitigations?.length > 0 && (
            <div>
              <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#00ff88", marginBottom:4 }}>
                🛡 MITIGATIONS
              </div>
              {pred.recommended_mitigations.slice(0,3).map((m,j)=>(
                <div key={j} style={{ fontSize:11, color:"#7ab0cc", marginBottom:3 }}>· {m}</div>
              ))}
            </div>
          )}

          {pred.confidence_reasoning && (
            <div style={{ marginTop:8, fontSize:10, color:"#3d7a9e", fontStyle:"italic" }}>
              Reasoning: {pred.confidence_reasoning}
            </div>
          )}
        </div>
      ))}

      {result?.synthesis_metadata && (
        <div style={{ background:"#071522", border:"1px solid #0e3a5a", borderRadius:5, padding:12 }}>
          <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e", marginBottom:6 }}>
            SYNTHESIS METADATA
          </div>
          <div style={{ fontSize:11, color:"#7ab0cc" }}>
            Sources: {result.synthesis_metadata.sources_considered?.join(", ")} ·{" "}
            Correlations: {result.synthesis_metadata.pattern_correlation_count} ·{" "}
            Threat Level: <span style={{ color:"#ff4757" }}>{result.synthesis_metadata.overall_threat_level}</span>
          </div>
          {result.synthesis_metadata.note && (
            <div style={{ marginTop:6, fontSize:10, color:"#ffa502" }}>{result.synthesis_metadata.note}</div>
          )}
        </div>
      )}

      {history.length > 0 && (
        <div className="panel">
          <div className="panel-hdr"><span className="panel-title">📋 Prediction History</span></div>
          <table className="vtable">
            <thead><tr><th>Title</th><th>Sector</th><th>Confidence</th><th>Created</th></tr></thead>
            <tbody>
              {history.slice(0,10).map((p,i)=>(
                <tr key={i}>
                  <td style={{ color:"#c8e6f5", maxWidth:250, overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>
                    {p.title}
                  </td>
                  <td>{p.sector}</td>
                  <td style={{ color:"#a55eea", fontFamily:"'Share Tech Mono',monospace" }}>{p.confidence}%</td>
                  <td style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:10, color:"#3d7a9e" }}>
                    {p.created_at?.slice(0,16)}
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
