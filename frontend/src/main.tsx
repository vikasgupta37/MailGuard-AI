import { useState, useEffect } from "react";
import { createRoot } from "react-dom/client";
import {
  ShieldCheck,
  LayoutDashboard,
  ScanLine,
  Inbox,
  Mail,
  History,
  FlaskConical,
  Menu,
  X,
  Plus,
  ChevronRight,
  ArrowRight,
  Search,
  LockKeyhole,
  LogOut,
} from "lucide-react";
import { api, ApiError, stamp, Row, Detail, Scenario, Report } from "./api";
import { Chip, pretty, Table, verdicts } from "./components";
import { Dashboard } from "./Dashboard";
import { Analyze } from "./Analyze";
import { LoginPage } from "./LoginPage";
import { ConnectedInbox } from "./ConnectedInbox";
import "./style.css";

const nav = [
  ["Overview", LayoutDashboard],
  ["Analyze email", ScanLine],
  ["Connected inbox", Mail],
  ["SOC review", Inbox],
  ["History", History],
  ["Demo lab", FlaskConical],
] as const;
function Workspace({ onExit }: { onExit: () => void }) {
  const [page, setPage] = useState(() =>
    new URLSearchParams(window.location.search).has("state") ? "Connected inbox" : "Overview",
  ),
    [menu, setMenu] = useState(false),
    [rows, setRows] = useState<Row[]>([]),
    [scenarios, setScenarios] = useState<Scenario[]>([]),
    [detail, setDetail] = useState<Detail>(),
    [role, setRole] = useState("reporter"),
    [mode, setMode] = useState("offline"),
    [limit, setLimit] = useState(262144),
    [busy, setBusy] = useState(""),
    [error, setError] = useState(""),
    [filter, setFilter] = useState("all"),
    [query, setQuery] = useState(""),
    [code, setCode] = useState(""),
    [draft, setDraft] = useState(""),
    [results, setResults] = useState<Record<string, string>>({}),
    [attempt, setAttempt] = useState(0);
  async function refresh() {
    setRows(await api<Row[]>("analyses"));
  }
  async function work(task: () => Promise<void>, label: string) {
    setError("");
    setBusy(label);
    try {
      await task();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy("");
    }
  }
  useEffect(() => {
    void work(async () => {
      let h = await api<{ mode: string; max_bytes: number }>("health");
      setMode(h.mode);
      setLimit(h.max_bytes);
      setScenarios(await api<Scenario[]>("scenarios"));
      try {
        setRole((await api<{ role: string }>("session")).role);
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) {
          onExit();
          return;
        }
        throw e;
      }
      if (sessionStorage.getItem("mg-new")) {
        sessionStorage.removeItem("mg-new");
        if (h.mode === "offline") {
          for (const n of ["06", "08", "04", "07", "02", "01"])
            await api("analyses", { scenario: "UC17-" + n });
        }
      }
      await refresh();
    }, "Opening workspace");
  }, [attempt]);
  function go(p: string) {
    setPage(p);
    setMenu(false);
    setError("");
  }
  async function open(r: Row) {
    await work(async () => {
      let d = await api<Detail>("analyses/" + r.analysis_id);
      setDetail(d);
      setDraft(d.report.user_notice);
      go("Assessment");
    }, "Opening assessment");
  }
  async function submit(p: object) {
    await work(async () => {
      let r = await api<Report>("analyses", p);
      setDetail(await api<Detail>("analyses/" + r.analysis_id));
      setDraft(r.user_notice);
      await refresh();
      go("Assessment");
    }, "Analyzing email");
  }
  async function decision(action: string) {
    if (!detail) return;
    await work(async () => {
      let d = await api<Detail>(
        "analyses/" + detail.report.analysis_id + "/approval",
        {
          action,
          revision: detail.report.revision,
          ...(action === "edit" ? { notice: draft } : {}),
        },
      );
      setDetail(d);
      setDraft(d.report.user_notice);
      await refresh();
    }, "Updating review");
  }
  const r = detail?.report;
  const desc: Record<string, string> = {
    Overview: "Email threat activity and analyst review across your workspace.",
    "Analyze email":
      "Inspect message headers, links, and attachments in a local analysis.",
    "Connected inbox": "Review Gmail messages and analyze them individually.",
    "SOC review": "Review pending assessments and authorize simulated notices.",
    History: "Search and reopen assessments in this workspace.",
    "Demo lab":
      "Compare the labeled synthetic scenarios with observed results.",
    Assessment: r?.analysis_id || "",
  };
  const login = (
    <form
      className="login"
      onSubmit={(e) => {
        e.preventDefault();
        void work(async () => {
          await api("session/analyst", { code });
          setRole("analyst");
          setCode("");
        }, "Verifying analyst");
      }}
    >
      <label>
        Local analyst code
        <input
          type="password"
          autoComplete="off"
          value={code}
          onChange={(e) => setCode(e.target.value)}
        />
      </label>
      <button className="secondary">
        <LockKeyhole size={15} /> Unlock review
      </button>
      <small>
        Session owner can retrieve the code from .local/analyst-code on the
        host.
      </small>
    </form>
  );
  return (
    <div className="shell">
      <aside className={menu ? "shown" : ""}>
        <div className="brand">
          <span>
            <ShieldCheck size={26} />
          </span>
          MailGuard <em>AI</em>
          <button className="mobile" onClick={() => setMenu(false)}>
            <X />
          </button>
        </div>
        <small className="navlabel">WORKSPACE</small>
        <nav>
          {nav.map(([p, Icon]) => (
            <button
              key={p}
              className={p === page ? "selected" : ""}
              onClick={() => go(p)}
            >
              <Icon size={18} />
              {p}
              {p === "SOC review" && (
                <small>
                  {
                    rows.filter((x) => x.approval_status === "pending_review")
                      .length
                  }
                </small>
              )}
            </button>
          ))}
        </nav>
        <div className="identity">
          <span className="avatar">MG</span>
          <div>
            <b>Local workspace</b>
            <small>Simulated {role}</small>
          </div>
          <button
            className="signout"
            aria-label="Sign out"
            title="Sign out"
            disabled={!!busy}
            onClick={() =>
              work(async () => {
                try {
                  await api("session/logout", {});
                } catch (e) {
                  if (!(e instanceof ApiError && e.status === 401)) throw e;
                }
                onExit();
              }, "Signing out")
            }
          >
            <LogOut size={18} />
          </button>
        </div>
      </aside>
      <main>
        <div className="top">
          <button
            className="mobile"
            onClick={() => setMenu(true)}
            aria-label="Open navigation"
          >
            <Menu />
          </button>
          <ShieldCheck size={15} /> Workspace <ChevronRight size={14} />{" "}
          <b>{page}</b>
          <span className="mode">
            <i />
            {mode === "offline" ? "Offline demo" : "Foundry mode"}
          </span>
        </div>
        <div className="content">
          <div className="heading">
            <div>
              <h1>{page === "Overview" ? "Security overview" : page}</h1>
              <p>{desc[page]}</p>
            </div>
            {page === "Overview" && (
              <button className="primary" onClick={() => go("Analyze email")}>
                <Plus size={16} /> Analyze email
              </button>
            )}
          </div>
          {error && (
            <div role="alert" className="error">
              {error}
              <button
                onClick={() => {
                  setError("");
                  setAttempt((a) => a + 1);
                }}
              >
                Reconnect
              </button>
            </div>
          )}
          {busy && (
            <div role="status" className="working">
              {busy}…
            </div>
          )}
          <fieldset disabled={!!busy}>
            {page === "Overview" && (
              <Dashboard rows={rows} open={open} go={go} />
            )}
            {page === "Analyze email" && (
              <Analyze scenarios={scenarios} limit={limit} run={submit} />
            )}
            <div hidden={page !== "Connected inbox"}>
              <ConnectedInbox limit={limit} onReport={open} onSaved={refresh} />
            </div>
            {(page === "History" || page === "SOC review") && (
              <section className="card records">
                <header>
                  <h2>
                    {page === "History" ? "Assessment archive" : "Review queue"}
                  </h2>
                  <span className="subtag">{role}</span>
                </header>
                {page === "History" ? (
                  <div className="filters">
                    <label>
                      <Search size={15} />
                      <input
                        aria-label="Search assessments"
                        placeholder="Search subject, domain or ID"
                        value={query}
                        onChange={(e) => setQuery(e.target.value)}
                      />
                    </label>
                    <select
                      aria-label="Filter verdict"
                      value={filter}
                      onChange={(e) => setFilter(e.target.value)}
                    >
                      <option value="all">All verdicts</option>
                      {verdicts.map((v) => (
                        <option key={v}>{v}</option>
                      ))}
                    </select>
                  </div>
                ) : (
                  role !== "analyst" && login
                )}
                <Table
                  rows={rows.filter((x) =>
                    page === "SOC review"
                      ? ["pending_review", "approved"].includes(
                          x.approval_status,
                        )
                      : (filter === "all" || x.verdict === filter) &&
                        [
                          x.summary.subject,
                          x.summary.sender_domain,
                          x.analysis_id,
                        ]
                          .join(" ")
                          .toLowerCase()
                          .includes(query.toLowerCase()),
                  )}
                  open={open}
                />
              </section>
            )}
            {page === "Demo lab" && (
              <section className="card records">
                <header>
                  <h2>Evaluation scenarios</h2>
                  <span className="subtag">{scenarios.length} fixtures</span>
                </header>
                {scenarios.map((s) => (
                  <div className="case" key={s.id}>
                    <div>
                      <small>{s.id}</small>
                      <b>{s.name}</b>
                      <small>
                        Expected {s.expected.verdict} · Observed{" "}
                        {results[s.id] || "unexecuted this session"}
                      </small>
                    </div>
                    <button
                      className="secondary"
                      onClick={() =>
                        work(async () => {
                          try {
                            const result = await api<Report>("analyses", {
                              scenario: s.id,
                            });
                            setResults((old) => ({
                              ...old,
                              [s.id]: result.verdict,
                            }));
                            await refresh();
                          } catch (e) {
                            if (
                              e instanceof ApiError &&
                              e.status === 422 &&
                              s.expected.verdict === "invalid"
                            ) {
                              setResults((old) => ({
                                ...old,
                                [s.id]: "invalid (422)",
                              }));
                              return;
                            }
                            throw e;
                          }
                        }, "Running scenario")
                      }
                    >
                      Run <ArrowRight size={14} />
                    </button>
                  </div>
                ))}
              </section>
            )}
            {page === "Assessment" && r && detail && (
              <>
                <section className="card">
                  <header>
                    <div>
                      <small>{r.summary.sender_domain}</small>
                      <h2>{r.summary.subject}</h2>
                    </div>
                    <Chip v={r.verdict} />
                  </header>
                  <div className="facts">
                    <div>
                      Confidence<b>{r.confidence.level}</b>
                    </div>
                    <div>
                      Threat score<b>{r.threat_score}</b>
                    </div>
                    <div>
                      Rubric<b>{r.rubric_version}</b>
                    </div>
                    <div>
                      Analysis mode<b>{r.mode}</b>
                    </div>
                  </div>
                  {r.assumptions.concat(r.missing_evidence).map((m) => (
                    <p key={m}>{m}</p>
                  ))}
                  <p>{r.recommended_actions.join(" ")}</p>
                </section>
                <section className="card">
                  <header>
                    <h2>Evidence explorer</h2>
                    <ScanLine size={17} />
                  </header>
                  <p>
                    From {r.summary.sender_domain} · Reputation{" "}
                    {r.summary.sender_reputation} · Return path{" "}
                    {r.summary.return_domain || "unavailable"} · Reply to{" "}
                    {r.summary.reply_domain || "unavailable"}
                  </p>
                  <div className="auth">
                    {Object.entries(r.summary.auth).map(([k, v]) => (
                      <span key={k}>
                        {k.toUpperCase()} <b>{v}</b>
                      </span>
                    ))}
                  </div>
                  {r.indicators.map((i) => (
                    <details key={i.indicator_id}>
                      <summary>
                        {i.description}
                        <span>
                          {i.evidence_id} · +{i.weight}
                        </span>
                      </summary>
                      <p>{r.evidence[i.evidence_id]}</p>
                      <small>{i.reason}</small>
                    </details>
                  ))}
                  {!r.indicators.length && (
                    <p>No weighted indicators observed.</p>
                  )}
                  {Object.entries({
                    "Knowledge records": r.knowledge_sources,
                    "Link domains": r.summary.links,
                    "Attachment metadata": r.summary.attachments,
                  }).map(([k, v]) => (
                    <details key={k}>
                      <summary>{k}</summary>
                      <pre>{JSON.stringify(v, null, 2)}</pre>
                    </details>
                  ))}
                </section>
                <section className="card">
                  <header>
                    <h2>Analyst review</h2>
                    <Chip v={r.approval_status} />
                  </header>
                  <p>Draft revision {r.revision} · Simulated notice</p>
                  <label>
                    Reporting employee
                    <textarea
                      value={draft}
                      onChange={(e) => setDraft(e.target.value)}
                      readOnly={role !== "analyst"}
                    />
                  </label>
                  <label>SOC note</label>
                  <p>{r.soc_note}</p>
                  {role !== "analyst" ? (
                    login
                  ) : (
                    <div className="actions">
                      <button
                        className="secondary"
                        disabled={draft === r.user_notice}
                        onClick={() => decision("edit")}
                      >
                        Save revision
                      </button>
                      <button
                        className="primary"
                        disabled={
                          r.approval_status !== "pending_review" ||
                          draft !== r.user_notice
                        }
                        onClick={() => decision("approve")}
                      >
                        Approve
                      </button>
                      <button
                        className="secondary"
                        disabled={r.approval_status !== "pending_review"}
                        onClick={() => decision("reject")}
                      >
                        Reject
                      </button>
                      <button
                        className="secondary"
                        disabled={draft !== r.user_notice}
                        onClick={() => decision("send")}
                      >
                        Simulate notice
                      </button>
                    </div>
                  )}
                  {detail.receipt && (
                    <p className="receipt">Mock receipt · {detail.receipt}</p>
                  )}
                  <h3>Approval history</h3>
                  {detail.events.map((e, i) => (
                    <p key={i}>
                      {stamp(e.time)} · {e.actor} · {pretty(e.action)} ·
                      revision {e.revision}
                    </p>
                  ))}
                </section>
              </>
            )}
          </fieldset>
          <footer>
            <ShieldCheck size={14} /> MailGuard AI{" "}
            <span>Detect. Analyze. Protect.</span>
          </footer>
        </div>
      </main>
    </div>
  );
}
function App() {
  const [signedIn, setSignedIn] = useState(
    () => !!sessionStorage.getItem("mg-session"),
  );
  if (!signedIn)
    return (
      <LoginPage
        onEnter={(token) => {
          sessionStorage.setItem("mg-session", token);
          sessionStorage.setItem("mg-new", "1");
          setSignedIn(true);
        }}
      />
    );
  return (
    <Workspace
      onExit={() => {
        sessionStorage.removeItem("mg-session");
        sessionStorage.removeItem("mg-new");
        setSignedIn(false);
      }}
    />
  );
}
createRoot(document.getElementById("root")!).render(<App />);
