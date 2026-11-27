import { useEffect, useState, type FormEvent } from "react";
import { Link2, RefreshCw, ScanLine } from "lucide-react";
import { api, ApiError, stamp, type Report } from "./api";
import { Chip } from "./components";
import "./inbox.css";

const localInbox =
  window.location.protocol === "http:" &&
  ["localhost", "127.0.0.1"].includes(window.location.hostname);

type Email = {
  uid: number | string;
  sender: string;
  subject: string;
  date: string;
  size: number;
};
type InboxPage = {
  messages: Email[];
  mailbox_version?: number;
  next_before: number | string | null;
};

export function ConnectedInbox({
  limit,
  onReport,
  onSaved,
}: {
  limit: number;
  onReport: (report: Report) => void;
  onSaved: () => Promise<void>;
}) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [inbox, setInbox] = useState<InboxPage>();
  const [reports, setReports] = useState<Record<string, Report>>({});
  const [google, setGoogle] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const credentials = () => ({
    email: email.trim(),
    app_password: password.trim(),
  });

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const state = params.get("state");
    if (state) window.history.replaceState(null, "", window.location.pathname);
    setBusy(
      state ? "Completing Google sign-in…" : "Checking inbox connection…",
    );
    async function restore() {
      try {
        const session = state
          ? await api<{ connected: boolean }>("inbox/google/complete", {
              state,
              code: params.get("code"),
            })
          : await api<{ connected: boolean }>("inbox/google/status");
        if (session.connected) {
          setGoogle(true);
          setInbox(await api<InboxPage>("inbox/google/messages", {}));
        }
      } catch (cause) {
        if (state || !(cause instanceof ApiError && cause.status === 401))
          setError((cause as Error).message);
      } finally {
        setBusy("");
      }
    }
    void restore();
  }, []);

  async function connectGoogle() {
    setError("");
    setBusy("Opening Google sign-in…");
    try {
      const { url } = await api<{ url: string }>("inbox/google/start", {
        origin: window.location.origin,
      });
      window.location.assign(url);
    } catch (cause) {
      setError((cause as Error).message);
      setBusy("");
    }
  }

  async function load(older = false) {
    setError("");
    setBusy(older ? "Loading older emails…" : "Reading inbox…");
    try {
      const page = google
        ? await api<InboxPage>(
            "inbox/google/messages",
            older ? { cursor: inbox?.next_before } : {},
          )
        : await api<InboxPage>("inbox/messages", {
            ...credentials(),
            ...(older && inbox
              ? {
                  before: inbox.next_before,
                  mailbox_version: inbox.mailbox_version,
                }
              : {}),
          });
      if (inbox && inbox.mailbox_version !== page.mailbox_version)
        setReports({});
      setInbox((current) =>
        older && current
          ? { ...page, messages: [...current.messages, ...page.messages] }
          : page,
      );
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy("");
    }
  }

  async function analyze(message: Email) {
    if (!inbox) return;
    setError("");
    setBusy("Analyzing email…");
    try {
      const report = google
        ? await api<Report>("inbox/google/analyses", { id: message.uid })
        : await api<Report>("inbox/analyses", {
            ...credentials(),
            uid: message.uid,
            mailbox_version: inbox.mailbox_version,
          });
      setReports((current) => ({ ...current, [message.uid]: report }));
      await onSaved();
      onReport(report);
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy("");
    }
  }

  async function disconnect() {
    try {
      if (google) await api("inbox/google/disconnect", {});
      setGoogle(false);
      setInbox(undefined);
      setPassword("");
      setEmail("");
      setReports({});
      setError("");
    } catch (cause) {
      setError((cause as Error).message);
    }
  }

  function connect(event: FormEvent) {
    event.preventDefault();
    void load();
  }

  return (
    <section className="card inbox-panel" aria-labelledby="inbox-title">
      <header className="inbox-heading">
        <div>
          <h2 id="inbox-title">
            {inbox || google ? "Gmail inbox" : "Connect Gmail"}
          </h2>
          <p>
            {google
              ? "Connected with Google"
              : inbox
                ? email
                : localInbox
                  ? "Allow MailGuard to read and analyze your inbox."
                  : "Google grants read-only inbox access. MailGuard saves analysis reports in your workspace history."}
          </p>
        </div>
        {(inbox || google) && (
          <div className="inbox-actions">
            <button
              className="secondary"
              disabled={!!busy}
              onClick={() => void load()}
            >
              <RefreshCw size={15} /> Refresh
            </button>
            <button
              className="secondary"
              disabled={!!busy}
              onClick={() => void disconnect()}
            >
              Disconnect
            </button>
          </div>
        )}
      </header>
      {!inbox && !google && (
        <div className="inbox-actions inbox-connect">
          <button
            className="primary"
            disabled={!!busy}
            onClick={() => void connectGoogle()}
          >
            <Link2 size={16} /> Continue with Google
          </button>
          {localInbox && (
            <button
              className="secondary"
              disabled={!!busy}
              aria-expanded={showPassword}
              onClick={() => {
                setShowPassword(!showPassword);
                setPassword("");
                setError("");
              }}
            >
              Use an app password
            </button>
          )}
        </div>
      )}
      {!inbox && !google && showPassword && (
        <form className="inbox-form" onSubmit={connect}>
          <label>
            Gmail address
            <input
              type="email"
              value={email}
              required
              maxLength={254}
              autoComplete="email"
              placeholder="you@gmail.com"
              onChange={(event) => setEmail(event.target.value)}
            />
          </label>
          <label>
            Google app password
            <input
              type="password"
              value={password}
              required
              maxLength={32}
              autoComplete="off"
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>
          <p>
            MailGuard reads your inbox without marking messages as read.
            Analysis stays local. Refreshing the browser or disconnecting clears
            the password.
          </p>
          <div className="inbox-actions">
            <button className="primary" disabled={!!busy} type="submit">
              <Link2 size={16} /> Connect inbox
            </button>
            <a
              href="https://support.google.com/accounts/answer/185833"
              target="_blank"
              rel="noreferrer"
            >
              Create an app password
            </a>
          </div>
        </form>
      )}
      {busy && <p role="status">{busy}</p>}
      {error && (
        <p role="alert" className="inbox-error">
          {error}
        </p>
      )}
      {inbox &&
        (inbox.messages.length ? (
          <>
            <div className="scroll">
              <table className="inbox-table">
                <thead>
                  <tr>
                    <th scope="col">Email</th>
                    <th scope="col">Date</th>
                    <th scope="col">Analysis</th>
                    <th scope="col">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {inbox.messages.map((message) => {
                    const report = reports[message.uid];
                    const date = Date.parse(message.date);
                    return (
                      <tr key={message.uid}>
                        <td>
                          <strong>{message.subject}</strong>
                          <small>{message.sender}</small>
                        </td>
                        <td>
                          {Number.isNaN(date) ? "—" : stamp(message.date)}
                        </td>
                        <td>
                          {report ? (
                            <Chip v={report.verdict} />
                          ) : message.size > limit ? (
                            "Exceeds size limit"
                          ) : (
                            "Pending"
                          )}
                        </td>
                        <td>
                          <button
                            className="secondary"
                            disabled={!!busy || message.size > limit}
                            onClick={() =>
                              report ? onReport(report) : void analyze(message)
                            }
                          >
                            <ScanLine size={15} />{" "}
                            {report ? "View report" : "Analyze"}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {inbox.next_before !== null && (
              <button
                className="secondary inbox-older"
                disabled={!!busy}
                onClick={() => void load(true)}
              >
                Load older emails
              </button>
            )}
          </>
        ) : (
          <p>No emails to show.</p>
        ))}
    </section>
  );
}
