import { useState } from "react";

const API_URL = import.meta.env.VITE_API_URL || "";
const DEMO_REPORT = JSON.stringify({
  "template-id": "sample-security-header",
  info: {
    name: "Sample missing security header",
    severity: "low",
    description: "Synthetic demo finding showing how Nuclei results are displayed.",
    remediation: "Review and configure appropriate security headers for the application.",
  },
  "matched-at": "https://example.com",
});

export default function App() {
  const [target, setTarget] = useState("");
  const [reportType, setReportType] = useState("nmap");
  const [report, setReport] = useState("");
  const [fileName, setFileName] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  function loadDemo() {
    setTarget("example.com");
    setReportType("nuclei");
    setReport(DEMO_REPORT);
    setFileName("synthetic-demo.jsonl");
    setResult(null);
    setError("");
  }

  async function loadFile(event) {
    const file = event.target.files?.[0];
    if (!file) return;
    if (file.size > 1_000_000) {
      setError("Choose a report smaller than 1 MB.");
      return;
    }
    setError("");
    setFileName(file.name);
    setReport(await file.text());
  }

  async function sendReport(endpoint, preview = false) {
    setError("");
    setResult(null);
    setBusy(true);
    try {
      const response = await fetch(`${API_URL}/api/${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, report_type: reportType, report, authorized }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Analysis failed.");
      setResult({ ...data, preview });
    } catch (requestError) {
      setError(requestError.message || "Could not connect to Sentinel AI backend.");
    } finally {
      setBusy(false);
    }
  }

  function submit(event) {
    event.preventDefault();
    return sendReport("analyze");
  }

  function previewReport() {
    return sendReport("parse", true);
  }

  return (
    <main className="shell">
      <header className="topbar">
        <a className="brand" href="/" aria-label="Sentinel AI home">
          <span className="brand-mark">S</span>
          <span>Sentinel <b>AI</b></span>
        </a>
        <span className="status"><i /> REPORT ANALYSIS</span>
      </header>

      <section className="intro">
        <p className="eyebrow">DEFENSIVE SECURITY WORKSPACE</p>
        <h1>Make security findings<br /><span>clear and actionable.</span></h1>
        <p className="intro-copy">
          Upload an existing Nmap or Nuclei report to understand risk and get
          practical, prioritized remediation steps.
        </p>
      </section>

      <section className="workspace">
        <form className="panel form-panel" onSubmit={submit}>
          <div className="section-title">
            <span className="step">01</span>
            <div><h2>Analyze a report</h2><p>No scans are launched by this app.</p></div>
          </div>
          <button type="button" className="demo-button" onClick={loadDemo}>Load synthetic demo report</button>

          <label htmlFor="target">Authorized domain</label>
          <input
            id="target"
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            placeholder="example.com"
            autoComplete="url"
            required
          />

          <label htmlFor="report-type">Report format</label>
          <select id="report-type" value={reportType} onChange={(event) => setReportType(event.target.value)}>
            <option value="nmap">Nmap XML</option>
            <option value="nuclei">Nuclei JSONL</option>
          </select>

          <label className="upload-label" htmlFor="report-file">
            <span className="upload-icon">↑</span>
            <strong>{fileName || "Choose a scan report"}</strong>
            <small>{fileName ? "Select another file to replace it" : "XML or JSONL · up to 1 MB"}</small>
          </label>
          <input id="report-file" className="file-input" type="file" accept=".xml,.jsonl,.json,.txt" onChange={loadFile} />
          <textarea
            aria-label="Report contents"
            value={report}
            onChange={(event) => { setReport(event.target.value); setFileName(""); }}
            placeholder={reportType === "nmap" ? "Or paste Nmap XML report contents here…" : "Or paste Nuclei JSONL report contents here…"}
            rows={5}
            required
          />

          <label className="consent">
            <input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} />
            <span>I confirm I’m authorized to assess this domain and handle this report.</span>
          </label>
          <button type="submit" disabled={busy || !authorized}>
            {busy ? "Analyzing report…" : "Analyze findings"} <span aria-hidden="true">→</span>
          </button>
          <button type="button" className="preview-button" disabled={busy || !authorized} onClick={previewReport}>
            {busy ? "Working…" : "Preview parsed findings (no AI)"}
          </button>
          <p className="privacy-note">Report data is processed in memory and is not saved by this app.</p>
          {error && <p className="error" role="alert">{error}</p>}
        </form>

        <section className="panel results-panel" aria-live="polite">
          {!result ? (
            <div className="empty-state">
              <div className="radar"><span /><span /><span /></div>
              <h2>Findings, made useful.</h2>
              <p>Your parsed results and AI-generated remediation guidance will appear here.</p>
              <div className="empty-chips"><span>Risk context</span><span>Clear explanations</span><span>Remediation steps</span></div>
            </div>
          ) : (
            <div className="results">
              <div className="results-heading">
                <div>
                  <p className="eyebrow">{result.preview ? "REPORT PREVIEW · NO AI USED" : "ANALYSIS COMPLETE"}</p>
                  <h2>{result.target}</h2>
                </div>
                <span className="count">{result.findings.length} findings</span>
              </div>
              {result.preview && <p className="demo-notice">Parsed report data only. AI explanation was not requested; synthetic sample data is illustrative and not a real scan.</p>}
              <div className="finding-list">
                {result.findings.map((finding, index) => (
                  <article className="finding" key={`${finding.source}-${finding.template_id || finding.port}-${index}`}>
                    <span className={`severity severity-${finding.severity}`}>{finding.severity}</span>
                    <div><h3>{finding.title}</h3>
                      <p>{finding.service ? `${finding.service}${finding.product ? ` · ${finding.product}` : ""}${finding.version ? ` ${finding.version}` : ""} · port ${finding.port}/${finding.protocol}` : finding.description || finding.matched_at || finding.template_id}</p>
                      {finding.remediation && <p className="remediation">Report remediation: {finding.remediation}</p>}
                    </div>
                  </article>
                ))}
              </div>
              {result.explanation && <div className="ai-summary"><div className="ai-label"><span>✦</span> AI EXPLANATION & REMEDIATION</div><div className="ai-copy">{result.explanation}</div></div>}
            </div>
          )}
        </section>
      </section>
      <footer><span>Sentinel AI</span><span>Use only with explicit authorization.</span></footer>
    </main>
  );
}
