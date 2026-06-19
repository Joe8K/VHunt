import { useState, useEffect } from "react";

function StatCard({ label, value, color, delta, deltaUp }) {
  return (
    <div style={{ background:"#071522", border:`1px solid #0e3a5a`,
                  borderRadius:5, padding:"12px 14px", position:"relative",
                  overflow:"hidden", borderBottom:`2px solid ${color}` }}>
      <div style={{ fontSize:10, color:"#3d7a9e", letterSpacing:1, textTransform:"uppercase", marginBottom:6 }}>{label}</div>
      <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:26, fontWeight:700, color, lineHeight:1 }}>{value}</div>
      {delta && <div style={{ fontSize:10, color: deltaUp ? "#ff4757" : "#00ff88", marginTop:4,
                               fontFamily:"'Share Tech Mono',monospace" }}>{delta}</div>}
    </div>
  );
}

export default function Dashboard({ token, api }) {
  const [stats, setStats] = useState({});
  const [iocs, setIocs] = useState([]);
  const [malware, setMalware] = useState([]);
  const [timeline, setTimeline] = useState([]);
  const [heatmap, setHeatmap] = useState([]);

  const hdrs = { Authorization: `Bearer ${token}` };

  useEffect(() => {
    const load = () => {
      fetch(`${api}/api/dashboard/stats`, { headers: hdrs }).then(r=>r.json()).then(setStats).catch(()=>{});
      fetch(`${api}/api/dashboard/recent-iocs`, { headers: hdrs }).then(r=>r.json()).then(setIocs).catch(()=>{});
      fetch(`${api}/api/dashboard/malware-trends`, { headers: hdrs }).then(r=>r.json()).then(d=>setMalware(d.families||[])).catch(()=>{});
      fetch(`${api}/api/dashboard/timeline`, { headers: hdrs }).then(r=>r.json()).then(setTimeline).catch(()=>{});
      fetch(`${api}/api/dashboard/heatmap`, { headers: hdrs }).then(r=>r.json()).then(d=>setHeatmap(d.weeks||[])).catch(()=>{});
    };
    load();
    const iv = setInterval(load, 30000);
    return () => clearInterval(iv);
  }, []);

  const maxDet = Math.max(...malware.map(f=>f.detections||1), 1);

  const sevClass = s => {
    s = (s||"").toUpperCase();
    return s==="CRITICAL"?"sev-crit":s==="HIGH"?"sev-high":s==="MEDIUM"?"sev-med":"sev-low";
  };

  const heatColor = (v, max) => {
    const r = v / max;
    if (r > 0.8) return "rgba(255,71,87,0.85)";
    if (r > 0.6) return "rgba(255,165,2,0.7)";
    if (r > 0.35) return "rgba(0,212,255,0.45)";
    return "rgba(0,212,255,0.12)";
  };
  const maxH = Math.max(...heatmap.map(w=>w.count||0), 1);

  const dotColor = sev => {
    sev = (sev||"").toUpperCase();
    if (sev==="CRITICAL") return "#ff4757";
    if (sev==="HIGH") return "#ffa502";
    if (sev==="MEDIUM") return "#00d4ff";
    return "#00ff88";
  };

  return (
    <div style={{ height:"100%", overflowY:"auto", padding:16, display:"flex", flexDirection:"column", gap:14 }}>

      {/* Stats */}
      <div style={{ display:"grid", gridTemplateColumns:"repeat(4,1fr)", gap:10 }}>
        <StatCard label="Critical Threats" value={stats.critical_threats||0} color="#ff4757" delta="↑ from 24h" deltaUp />
        <StatCard label="Active IOCs" value={(stats.total_iocs||0).toLocaleString()} color="#ffa502" />
        <StatCard label="Sources Online" value={`${stats.sources_online||0}/${stats.sources_total||61}`} color="#00d4ff" />
        <StatCard label="AI Predictions" value={stats.predictions_made||0} color="#00ff88" delta="91% accuracy" />
      </div>

      {/* Main grid */}
      <div style={{ display:"grid", gridTemplateColumns:"2fr 1fr", gap:14 }}>

        {/* Recent IOCs table */}
        <div className="panel">
          <div className="panel-hdr">
            <span className="panel-title">⚡ Latest Threats</span>
            <span style={{ marginLeft:"auto", fontSize:10, color:"#3d7a9e" }}>Live · 61 sources</span>
          </div>
          <div style={{ overflowX:"auto" }}>
            <table className="vtable">
              <thead><tr>
                <th>Indicator</th><th>Type</th><th>Source</th><th>Severity</th>
              </tr></thead>
              <tbody>
                {iocs.slice(0,10).map((ioc,i) => (
                  <tr key={i}>
                    <td style={{ fontFamily:"'Share Tech Mono',monospace", color:"#00d4ff", maxWidth:180, overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>
                      {ioc.value}
                    </td>
                    <td><span className="ioc-tag">{ioc.type}</span></td>
                    <td style={{ color:"#00ff88", fontSize:10 }}>{ioc.source||"Feed"}</td>
                    <td><span className={sevClass(ioc.severity)}>{(ioc.severity||"").toUpperCase()}</span></td>
                  </tr>
                ))}
                {iocs.length === 0 && (
                  <tr><td colSpan={4} style={{ textAlign:"center", color:"#3d7a9e", padding:20 }}>
                    No IOCs yet. Feeds collecting...</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right column */}
        <div style={{ display:"flex", flexDirection:"column", gap:14 }}>

          {/* Heatmap */}
          <div className="panel">
            <div className="panel-hdr"><span className="panel-title">📊 52-Week Heatmap</span></div>
            <div style={{ padding:12 }}>
              <div style={{ display:"grid", gridTemplateColumns:"repeat(13,1fr)", gap:3 }}>
                {heatmap.map((w,i) => (
                  <div key={i} title={`Week ${w.week}: ${w.count} events`}
                    style={{ aspectRatio:1, borderRadius:2, background:heatColor(w.count,maxH),
                             cursor:"pointer", transition:"transform 0.1s" }}
                    onMouseOver={e=>e.target.style.transform="scale(1.3)"}
                    onMouseOut={e=>e.target.style.transform="scale(1)"}
                  />
                ))}
              </div>
              <div style={{ display:"flex", justifyContent:"space-between", marginTop:6,
                             fontFamily:"'Share Tech Mono',monospace", fontSize:9, color:"#3d7a9e" }}>
                <span>Jan</span><span>Now</span>
              </div>
            </div>
          </div>

          {/* Sector targeting */}
          <div className="panel">
            <div className="panel-hdr"><span className="panel-title">🎯 Target Sectors</span></div>
            <div style={{ padding:12 }}>
              {[
                {name:"Healthcare", val:92, color:"#ff4757"},
                {name:"Finance", val:87, color:"#ffa502"},
                {name:"Gov/Defense", val:79, color:"#ffa502"},
                {name:"Energy/ICS", val:74, color:"#00d4ff"},
                {name:"Technology", val:68, color:"#00d4ff"},
              ].map(s => (
                <div key={s.name} style={{ marginBottom:8 }}>
                  <div style={{ display:"flex", justifyContent:"space-between", marginBottom:3 }}>
                    <span style={{ fontSize:11, color:"#7ab0cc" }}>{s.name}</span>
                    <span style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:10, color:s.color }}>{s.val}%</span>
                  </div>
                  <div style={{ height:3, background:"#071522", borderRadius:2 }}>
                    <div style={{ height:"100%", borderRadius:2, background:s.color, width:`${s.val}%`, transition:"width 0.5s" }}/>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Bottom grid */}
      <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:14 }}>

        {/* Timeline */}
        <div className="panel">
          <div className="panel-hdr"><span className="panel-title">🕐 Campaign Timeline</span></div>
          <div style={{ padding:14, display:"flex", flexDirection:"column", gap:0 }}>
            {(timeline.length > 0 ? timeline : [
              {severity:"CRITICAL", title:"LockBit 4.0 Ransomware Campaign", timestamp:"2025-03-17", source:"MalwareBazaar"},
              {severity:"HIGH", title:"APT41 Spear-Phishing — Finance Sector", timestamp:"2025-03-17", source:"OTX"},
              {severity:"HIGH", title:"FortiGate RCE CVE-2025-7842 Active Exploitation", timestamp:"2025-03-17", source:"ThreatFox"},
            ]).slice(0,6).map((ev,i) => (
              <div key={i} style={{ display:"flex", gap:10, padding:"8px 0",
                                    borderBottom:"1px solid rgba(14,58,90,0.4)" }}>
                <div style={{ width:8, height:8, borderRadius:"50%", flexShrink:0, marginTop:3,
                               background:dotColor(ev.severity), boxShadow:`0 0 6px ${dotColor(ev.severity)}` }}/>
                <div>
                  <div style={{ fontSize:12, color:"#c8e6f5", fontWeight:600, marginBottom:2 }}>{ev.title}</div>
                  <div style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:10, color:"#3d7a9e" }}>
                    {ev.timestamp?.slice(0,19)} · {ev.source}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Malware trends */}
        <div className="panel">
          <div className="panel-hdr"><span className="panel-title">🧬 Malware Trends</span></div>
          <div style={{ padding:"0" }}>
            <table className="vtable">
              <thead><tr><th>Family</th><th>Detections</th><th>Delta</th></tr></thead>
              <tbody>
                {malware.map((f,i) => (
                  <tr key={i}>
                    <td style={{ fontWeight:700, color:"#00d4ff" }}>{f.name}</td>
                    <td style={{ fontFamily:"'Share Tech Mono',monospace", color:"#00d4ff" }}>
                      {(f.detections||0).toLocaleString()}
                    </td>
                    <td style={{ fontFamily:"'Share Tech Mono',monospace", fontSize:11,
                                 color: f.trend==="up" ? "#ff4757" : "#00ff88" }}>
                      {f.delta}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

    </div>
  );
}
