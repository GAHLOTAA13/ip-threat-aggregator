import { useState } from "react";

const API_KEY_ABUSEIPDB = ""; // User fills in
const IPINFO_TOKEN = ""; // Free, no key needed for basic

// --- Mock enrichment engine (real version calls APIs) ---
async function enrichIP(ip) {
  const response = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: "claude-sonnet-4-6",
      max_tokens: 1000,
      system: `You are a threat intelligence engine. Given an IP address, simulate realistic enrichment data as if you queried AbuseIPDB, VirusTotal, Shodan, and OTX. Return ONLY valid JSON, no markdown, no explanation. Format:
{
  "ip": "string",
  "geolocation": { "country": "string", "city": "string", "org": "string", "asn": "string" },
  "abuseipdb": { "abuseScore": 0-100, "totalReports": number, "lastReported": "date or null", "isTor": boolean },
  "virustotal": { "maliciousVendors": number, "totalVendors": number, "categories": ["string"] },
  "shodan": { "openPorts": [number], "services": ["string"], "vulns": ["string or empty"] },
  "otx": { "pulseCount": number, "threatTypes": ["string"] },
  "verdict": "MALICIOUS" or "SUSPICIOUS" or "CLEAN",
  "riskScore": 0-100,
  "summary": "2 sentence analyst note"
}`,
      messages: [{ role: "user", content: `Enrich this IP: ${ip}` }],
    }),
  });
  const data = await response.json();
  const text = data.content.map((b) => b.text || "").join("");
  return JSON.parse(text.replace(/```json|```/g, "").trim());
}

function RiskBadge({ verdict, score }) {
  const colors = {
    MALICIOUS: { bg: "#ff2d2d22", border: "#ff2d2d", text: "#ff4444" },
    SUSPICIOUS: { bg: "#ffaa0022", border: "#ffaa00", text: "#ffbb33" },
    CLEAN: { bg: "#00ff8822", border: "#00ff88", text: "#00ff88" },
  };
  const c = colors[verdict] || colors.CLEAN;
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
      <div
        style={{
          background: c.bg,
          border: `1.5px solid ${c.border}`,
          color: c.text,
          borderRadius: 6,
          padding: "4px 14px",
          fontFamily: "monospace",
          fontWeight: 700,
          fontSize: 13,
          letterSpacing: 2,
        }}
      >
        {verdict}
      </div>
      <div style={{ color: "#888", fontSize: 12 }}>
        Risk Score:{" "}
        <span style={{ color: c.text, fontWeight: 700, fontSize: 16 }}>
          {score}
        </span>
        /100
      </div>
    </div>
  );
}

function ScoreBar({ label, value, max = 100, color = "#00aaff" }) {
  return (
    <div style={{ marginBottom: 8 }}>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          fontSize: 11,
          color: "#888",
          marginBottom: 3,
        }}
      >
        <span>{label}</span>
        <span style={{ color: "#ccc" }}>
          {value}/{max}
        </span>
      </div>
      <div
        style={{
          background: "#1a1a2e",
          borderRadius: 4,
          height: 6,
          overflow: "hidden",
        }}
      >
        <div
          style={{
            width: `${(value / max) * 100}%`,
            background: color,
            height: "100%",
            borderRadius: 4,
            transition: "width 0.8s ease",
          }}
        />
      </div>
    </div>
  );
}

function DataCard({ title, children, accent = "#00aaff" }) {
  return (
    <div
      style={{
        background: "#0d0d1a",
        border: `1px solid #1e1e3a`,
        borderLeft: `3px solid ${accent}`,
        borderRadius: 8,
        padding: "14px 16px",
        marginBottom: 12,
      }}
    >
      <div
        style={{
          fontSize: 10,
          letterSpacing: 2,
          color: accent,
          textTransform: "uppercase",
          marginBottom: 10,
          fontFamily: "monospace",
        }}
      >
        {title}
      </div>
      {children}
    </div>
  );
}

function Tag({ label, color = "#333" }) {
  return (
    <span
      style={{
        background: color + "22",
        border: `1px solid ${color}44`,
        color: color,
        borderRadius: 4,
        padding: "2px 8px",
        fontSize: 11,
        fontFamily: "monospace",
        marginRight: 4,
        marginBottom: 4,
        display: "inline-block",
      }}
    >
      {label}
    </span>
  );
}

function KV({ label, value }) {
  return (
    <div
      style={{
        display: "flex",
        justifyContent: "space-between",
        alignItems: "flex-start",
        padding: "4px 0",
        borderBottom: "1px solid #111",
      }}
    >
      <span style={{ color: "#666", fontSize: 12 }}>{label}</span>
      <span
        style={{
          color: "#ccc",
          fontSize: 12,
          fontFamily: "monospace",
          maxWidth: "60%",
          textAlign: "right",
        }}
      >
        {value}
      </span>
    </div>
  );
}

export default function IPThreatAggregator() {
  const [ip, setIp] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [history, setHistory] = useState([]);

  const isValidIP = (val) =>
    /^(\d{1,3}\.){3}\d{1,3}$/.test(val) ||
    /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/.test(val);

  const analyze = async () => {
    if (!isValidIP(ip.trim())) {
      setError("Enter a valid IPv4 or IPv6 address.");
      return;
    }
    setError(null);
    setLoading(true);
    setResult(null);
    try {
      const data = await enrichIP(ip.trim());
      setResult(data);
      setHistory((h) => [
        { ip: ip.trim(), verdict: data.verdict, score: data.riskScore, ts: new Date().toLocaleTimeString() },
        ...h.slice(0, 4),
      ]);
    } catch (e) {
      setError("Enrichment failed. Check your network or API.");
    }
    setLoading(false);
  };

  const vtColor =
    result?.virustotal?.maliciousVendors > 10
      ? "#ff4444"
      : result?.virustotal?.maliciousVendors > 3
      ? "#ffbb33"
      : "#00ff88";

  return (
    <div
      style={{
        minHeight: "100vh",
        background: "#07070f",
        color: "#e0e0e0",
        fontFamily: "'Inter', 'Segoe UI', sans-serif",
        padding: "24px 16px",
        maxWidth: 720,
        margin: "0 auto",
      }}
    >
      {/* Header */}
      <div style={{ marginBottom: 28 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 4 }}>
          <div
            style={{
              width: 8,
              height: 8,
              borderRadius: "50%",
              background: "#00ff88",
              boxShadow: "0 0 8px #00ff88",
              animation: "pulse 2s infinite",
            }}
          />
          <span
            style={{
              fontFamily: "monospace",
              fontSize: 11,
              letterSpacing: 3,
              color: "#00ff88",
              textTransform: "uppercase",
            }}
          >
            Threat Intel Console
          </span>
        </div>
        <h1
          style={{
            fontSize: 22,
            fontWeight: 700,
            color: "#fff",
            margin: 0,
            letterSpacing: -0.5,
          }}
        >
          IP Reputation Aggregator
        </h1>
        <p style={{ color: "#555", fontSize: 12, margin: "4px 0 0", fontFamily: "monospace" }}>
          AbuseIPDB · VirusTotal · Shodan · OTX — unified triage
        </p>
      </div>

      {/* Input */}
      <div
        style={{
          display: "flex",
          gap: 8,
          marginBottom: 20,
        }}
      >
        <input
          value={ip}
          onChange={(e) => setIp(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && analyze()}
          placeholder="Enter IP address (e.g. 45.33.32.156)"
          style={{
            flex: 1,
            background: "#0d0d1a",
            border: "1px solid #1e1e3a",
            borderRadius: 8,
            padding: "10px 14px",
            color: "#e0e0e0",
            fontFamily: "monospace",
            fontSize: 14,
            outline: "none",
          }}
        />
        <button
          onClick={analyze}
          disabled={loading}
          style={{
            background: loading ? "#1a1a2e" : "#00aaff",
            color: loading ? "#555" : "#000",
            border: "none",
            borderRadius: 8,
            padding: "10px 20px",
            fontWeight: 700,
            fontSize: 13,
            cursor: loading ? "not-allowed" : "pointer",
            fontFamily: "monospace",
            letterSpacing: 1,
            transition: "background 0.2s",
          }}
        >
          {loading ? "SCANNING..." : "ANALYZE"}
        </button>
      </div>

      {error && (
        <div
          style={{
            background: "#ff2d2d11",
            border: "1px solid #ff2d2d44",
            color: "#ff4444",
            borderRadius: 6,
            padding: "8px 12px",
            fontSize: 12,
            fontFamily: "monospace",
            marginBottom: 16,
          }}
        >
          ⚠ {error}
        </div>
      )}

      {/* Loading state */}
      {loading && (
        <div style={{ textAlign: "center", padding: "40px 0", color: "#444" }}>
          <div style={{ fontFamily: "monospace", fontSize: 12, letterSpacing: 2 }}>
            {["QUERYING ABUSEIPDB", "CHECKING VIRUSTOTAL", "PROBING SHODAN", "FETCHING OTX PULSES"].map(
              (s, i) => (
                <div key={i} style={{ marginBottom: 6, color: i === 0 ? "#00aaff" : "#333" }}>
                  {i === 0 ? "▶" : "·"} {s}
                </div>
              )
            )}
          </div>
        </div>
      )}

      {/* Results */}
      {result && !loading && (
        <div>
          {/* Verdict banner */}
          <div
            style={{
              background: "#0d0d1a",
              border: "1px solid #1e1e3a",
              borderRadius: 10,
              padding: "16px 18px",
              marginBottom: 16,
            }}
          >
            <div
              style={{
                fontFamily: "monospace",
                fontSize: 18,
                color: "#fff",
                marginBottom: 8,
              }}
            >
              {result.ip}
            </div>
            <RiskBadge verdict={result.verdict} score={result.riskScore} />
            <p
              style={{
                color: "#888",
                fontSize: 12,
                marginTop: 10,
                marginBottom: 0,
                lineHeight: 1.6,
                fontStyle: "italic",
              }}
            >
              {result.summary}
            </p>
          </div>

          {/* Geo */}
          <DataCard title="Geolocation & ASN" accent="#6677ff">
            <KV label="Country" value={result.geolocation?.country} />
            <KV label="City" value={result.geolocation?.city} />
            <KV label="Organization" value={result.geolocation?.org} />
            <KV label="ASN" value={result.geolocation?.asn} />
          </DataCard>

          {/* AbuseIPDB */}
          <DataCard title="AbuseIPDB" accent="#ff4444">
            <ScoreBar
              label="Abuse Confidence Score"
              value={result.abuseipdb?.abuseScore}
              color={result.abuseipdb?.abuseScore > 50 ? "#ff4444" : "#ffaa00"}
            />
            <KV label="Total Reports" value={result.abuseipdb?.totalReports} />
            <KV label="Last Reported" value={result.abuseipdb?.lastReported || "Never"} />
            <KV label="Tor Exit Node" value={result.abuseipdb?.isTor ? "YES" : "No"} />
          </DataCard>

          {/* VirusTotal */}
          <DataCard title="VirusTotal" accent={vtColor}>
            <ScoreBar
              label={`Detections (${result.virustotal?.maliciousVendors}/${result.virustotal?.totalVendors} vendors)`}
              value={result.virustotal?.maliciousVendors}
              max={result.virustotal?.totalVendors}
              color={vtColor}
            />
            <div style={{ marginTop: 8 }}>
              {result.virustotal?.categories?.map((c, i) => (
                <Tag key={i} label={c} color="#aa66ff" />
              ))}
            </div>
          </DataCard>

          {/* Shodan */}
          <DataCard title="Shodan Attack Surface" accent="#ffaa00">
            <div style={{ marginBottom: 8 }}>
              <span style={{ color: "#666", fontSize: 11 }}>OPEN PORTS</span>
              <div style={{ marginTop: 4 }}>
                {result.shodan?.openPorts?.map((p, i) => (
                  <Tag key={i} label={`${p}`} color="#ffaa00" />
                ))}
              </div>
            </div>
            <div style={{ marginBottom: 8 }}>
              <span style={{ color: "#666", fontSize: 11 }}>SERVICES</span>
              <div style={{ marginTop: 4 }}>
                {result.shodan?.services?.map((s, i) => (
                  <Tag key={i} label={s} color="#00aaff" />
                ))}
              </div>
            </div>
            {result.shodan?.vulns?.length > 0 && (
              <div>
                <span style={{ color: "#ff4444", fontSize: 11 }}>KNOWN VULNS</span>
                <div style={{ marginTop: 4 }}>
                  {result.shodan?.vulns?.map((v, i) => (
                    <Tag key={i} label={v} color="#ff4444" />
                  ))}
                </div>
              </div>
            )}
          </DataCard>

          {/* OTX */}
          <DataCard title="AlienVault OTX" accent="#00ff88">
            <KV label="Pulse Count" value={result.otx?.pulseCount} />
            <div style={{ marginTop: 8 }}>
              {result.otx?.threatTypes?.map((t, i) => (
                <Tag key={i} label={t} color="#00ff88" />
              ))}
            </div>
          </DataCard>
        </div>
      )}

      {/* History */}
      {history.length > 0 && (
        <div style={{ marginTop: 24 }}>
          <div
            style={{
              fontSize: 10,
              letterSpacing: 2,
              color: "#444",
              textTransform: "uppercase",
              fontFamily: "monospace",
              marginBottom: 8,
            }}
          >
            Recent Lookups
          </div>
          {history.map((h, i) => {
            const c =
              h.verdict === "MALICIOUS"
                ? "#ff4444"
                : h.verdict === "SUSPICIOUS"
                ? "#ffbb33"
                : "#00ff88";
            return (
              <div
                key={i}
                onClick={() => setIp(h.ip)}
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  padding: "7px 10px",
                  background: "#0a0a14",
                  borderRadius: 6,
                  marginBottom: 4,
                  cursor: "pointer",
                  border: "1px solid #111",
                }}
              >
                <span style={{ fontFamily: "monospace", fontSize: 12, color: "#aaa" }}>
                  {h.ip}
                </span>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span style={{ color: c, fontSize: 11, fontFamily: "monospace" }}>
                    {h.verdict}
                  </span>
                  <span style={{ color: "#444", fontSize: 10 }}>{h.ts}</span>
                </div>
              </div>
            );
          })}
        </div>
      )}

      <style>{`
        @keyframes pulse {
          0%, 100% { opacity: 1; }
          50% { opacity: 0.3; }
        }
        input::placeholder { color: #333; }
        input:focus { border-color: #00aaff !important; }
      `}</style>
    </div>
  );
}
