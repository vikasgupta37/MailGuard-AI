import { useState } from "react";
import { ScanLine, Upload } from "lucide-react";
import { Scenario } from "./api";
export function Analyze({
  scenarios,
  limit,
  run,
}: {
  scenarios: Scenario[];
  limit: number;
  run: (p: object) => Promise<void>;
}) {
  const [tab, setTab] = useState("Sample email"),
    [sample, setSample] = useState("UC17-01"),
    [raw, setRaw] = useState(""),
    [file, setFile] = useState<File>(),
    [err, setErr] = useState("");
  async function submit() {
    setErr("");
    try {
      if (tab === "Sample email") await run({ scenario: sample });
      else if (tab === "Paste email") {
        if (!raw.trim()) throw Error("Paste an RFC email with a From header.");
        await run({ raw });
      } else {
        if (
          !file ||
          !file.name.toLowerCase().endsWith(".eml") ||
          file.size > limit
        )
          throw Error("Choose an .eml within the displayed size limit.");
        const bytes = new Uint8Array(await file.arrayBuffer());
        await run({
          filename: file.name,
          file: btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join("")),
        });
      }
    } catch (e) {
      setErr((e as Error).message);
    }
  }
  return (
    <section className="card formpanel">
      <header>
        <h2>Email intake</h2>
        <ScanLine size={18} />
      </header>
      <div className="tabs">
        {["Sample email", "Paste email", "Upload EML"].map((t) => (
          <button
            className={tab === t ? "active" : ""}
            onClick={() => {
              setTab(t);
              setErr("");
            }}
            key={t}
          >
            {t}
          </button>
        ))}
      </div>
      {tab === "Sample email" ? (
        <label>
          Synthetic scenario
          <select value={sample} onChange={(e) => setSample(e.target.value)}>
            {scenarios.map((s) => (
              <option key={s.id} value={s.id}>
                {s.id} · {s.name}
              </option>
            ))}
          </select>
        </label>
      ) : tab === "Paste email" ? (
        <label>
          Raw email
          <textarea
            rows={10}
            value={raw}
            onChange={(e) => setRaw(e.target.value)}
            placeholder={
              "From: team@aster.test\nSubject: Weekly notes\n\nMessage body"
            }
          />
        </label>
      ) : (
        <label>
          <Upload size={20} /> Email file
          <input
            type="file"
            accept=".eml"
            onChange={(e) => setFile(e.target.files?.[0])}
          />
        </label>
      )}
      <small>
        Use synthetic or anonymized data. Maximum {Math.floor(limit / 1024)} KB.
      </small>
      {err && <p role="alert">{err}</p>}
      <button className="primary" onClick={submit}>
        <ScanLine size={16} /> Run analysis
      </button>
    </section>
  );
}
