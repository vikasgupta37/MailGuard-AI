import {
  Mail,
  ShieldAlert,
  TriangleAlert,
  Inbox,
  Layers,
  ArrowUpRight,
} from "lucide-react";
import { Row } from "./api";
import { Table, verdicts } from "./components";
export function Dashboard({
  rows,
  open,
  go,
}: {
  rows: Row[];
  open: (r: Row) => void;
  go: (s: string) => void;
}) {
  const counts = verdicts.map(
      (v) => rows.filter((r) => r.verdict === v).length,
    ),
    pending = rows.filter((r) => r.approval_status === "pending_review").length;
  const cards = [
    ["Emails analyzed", rows.length, Mail, "blue"],
    ["Phishing detected", counts[0], ShieldAlert, "red"],
    ["Suspicious emails", counts[1], TriangleAlert, "amber"],
    ["Pending review", pending, Inbox, "purple"],
  ] as const;
  const days = Array.from({ length: 7 }, (_, i) => {
    let d = new Date();
    d.setDate(d.getDate() - 6 + i);
    return {
      label: d.toLocaleDateString(undefined, { weekday: "short" }),
      count: rows.filter(
        (r) => new Date(r.created_at).toDateString() === d.toDateString(),
      ).length,
      classes: verdicts.map(
        (v) =>
          rows.filter(
            (r) =>
              r.verdict === v &&
              new Date(r.created_at).toDateString() === d.toDateString(),
          ).length,
      ),
    };
  });
  let pos = 0;
  const ring = counts
    .map((n, i) => {
      const start = pos;
      pos += (n / (rows.length || 1)) * 100;
      return "var(--v" + i + ") " + start + "% " + pos + "%";
    })
    .join(",");
  return (
    <>
      <div className="cards">
        {cards.map(([label, n, Icon, c]) => (
          <div className="card metric" key={label}>
            <span className={"tile " + c}>
              <Icon size={18} />
            </span>
            <small>{label}</small>
            <strong>{n.toString().padStart(2, "0")}</strong>
          </div>
        ))}
      </div>
      <div className="charts">
        <section className="card">
          <header>
            <h2>Analysis activity</h2>
            <span className="subtag">Last 7 days</span>
          </header>
          <div className="chartkey">Daily volume by verdict</div>
          <div className="bars">
            {days.map((d, i) => (
              <div key={i} className="barcol">
                <b>{d.count}</b>
                <div
                  className="stackbar"
                  title={verdicts
                    .map((v, j) => v + ": " + d.classes[j])
                    .join(", ")}
                  style={{
                    height: Math.max(
                      2,
                      (d.count / Math.max(1, ...days.map((x) => x.count))) * 92,
                    ),
                  }}
                >
                  {d.classes.map(
                    (n, j) =>
                      n > 0 && (
                        <span
                          key={j}
                          style={{ flex: n, background: "var(--v" + j + ")" }}
                        />
                      ),
                  )}
                </div>
                <small>{d.label}</small>
              </div>
            ))}
          </div>
        </section>
        <section className="card">
          <header>
            <h2>Verdict breakdown</h2>
            <Layers size={16} />
          </header>
          <div className="distribution">
            <div
              className="donut"
              style={{
                background: rows.length
                  ? "conic-gradient(" + ring + ")"
                  : "#303749",
              }}
            >
              <div>
                <b>{rows.length}</b>
                <small>Total emails</small>
              </div>
            </div>
            <div className="legend">
              {verdicts.map((v, i) => (
                <div key={v}>
                  <i style={{ background: "var(--v" + i + ")" }} />
                  {v}
                  <b>{counts[i]}</b>
                </div>
              ))}
            </div>
          </div>
        </section>
      </div>
      <section className="card records">
        <header>
          <h2>Recent assessments</h2>
          <button onClick={() => go("History")}>
            View history <ArrowUpRight size={15} />
          </button>
        </header>
        <Table rows={rows.slice(0, 6)} open={open} />
      </section>
    </>
  );
}
