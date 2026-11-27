import { ChevronRight, Mail } from "lucide-react";
import { Row, Verdict, stamp } from "./api";
export const verdicts: Verdict[] = [
  "phishing",
  "suspicious",
  "benign",
  "spam",
  "inconclusive",
];
export const pretty = (s: string) => s.replaceAll("_", " ");
export const Chip = ({ v }: { v: string }) => (
  <span className={"chip " + v}>
    <i />
    {pretty(v)}
  </span>
);
export function Table({ rows, open }: { rows: Row[]; open: (r: Row) => void }) {
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            <th>Email / sender</th>
            <th>Verdict</th>
            <th>Review status</th>
            <th>Analyzed</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.analysis_id}>
              <td>
                <button className="mailrow" onClick={() => open(r)}>
                  <span className="mailicon">
                    <Mail size={16} />
                  </span>
                  <span>
                    <b>{r.summary.subject}</b>
                    <small>{r.summary.sender_domain}</small>
                  </span>
                </button>
              </td>
              <td>
                <Chip v={r.verdict} />
              </td>
              <td className="status">{pretty(r.approval_status)}</td>
              <td>{stamp(r.created_at)}</td>
              <td>
                <button aria-label="Open assessment" onClick={() => open(r)}>
                  <ChevronRight size={16} />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {!rows.length && <p className="empty">No matching assessments.</p>}
    </div>
  );
}
