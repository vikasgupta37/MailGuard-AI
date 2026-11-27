import { useState, type FormEvent } from "react";
import {
  ArrowRight,
  Check,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Mail,
  ScanLine,
  ShieldCheck,
} from "lucide-react";
import { api } from "./api";
import "./login.css";

export function LoginPage({ onEnter }: { onEnter: (token: string) => void }) {
  const [analyst, setAnalyst] = useState(true);
  const [code, setCode] = useState("");
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  function choose(value: boolean) {
    setAnalyst(value);
    setCode("");
    setShow(false);
    setError("");
  }
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const session = await api<{ token: string }>(
        analyst ? "session/login" : "session",
        analyst ? { code } : {},
      );
      onEnter(session.token);
    } catch (e) {
      setError(
        e instanceof TypeError
          ? "Cannot reach the local backend. Start MailGuard and try again."
          : (e as Error).message,
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <main className="entry">
      <div className="entry-brand">
        <span>
          <ShieldCheck size={25} />
        </span>
        MailGuard <em>AI</em>
      </div>
      <div className="entry-grid">
        <section className="entry-intro" aria-label="MailGuard email security">
          <div className="radar" aria-hidden="true">
            <div className="orbit orbit-outer" />
            <div className="orbit orbit-middle" />
            <div className="orbit orbit-inner" />
            <div className="beam" />
            <div className="radar-mail">
              <Mail size={42} strokeWidth={1.45} />
              <i>
                <Check size={13} />
              </i>
            </div>
            <i className="blip b-one" />
            <i className="blip b-two" />
            <i className="blip b-three" />
          </div>
          <div className="entry-kicker">
            <ScanLine size={15} /> EMAIL THREAT ANALYSIS
          </div>
          <h2>
            Detect. Analyze.
            <br />
            <span>Protect.</span>
          </h2>
          <p>
            Inspect suspicious emails, trace the evidence, and review
            notifications in one local workspace.
          </p>
        </section>
        <section className="entry-panel">
          <div className="entry-icon">
            <Fingerprint size={28} />
          </div>
          <h1>Workspace sign in</h1>
          <p>Choose how you want to access MailGuard.</p>
          <form onSubmit={submit}>
            <fieldset disabled={busy}>
              <legend>Workspace role</legend>
              <div className="entry-roles">
                <button
                  type="button"
                  aria-pressed={analyst}
                  onClick={() => choose(true)}
                >
                  <ShieldCheck size={17} /> SOC analyst
                </button>
                <button
                  type="button"
                  aria-pressed={!analyst}
                  onClick={() => choose(false)}
                >
                  <Mail size={17} /> Reporter
                </button>
              </div>
              {analyst ? (
                <>
                  <label htmlFor="access-code">Analyst access code</label>
                  <div className="entry-input">
                    <KeyRound size={16} />
                    <input
                      id="access-code"
                      type={show ? "text" : "password"}
                      value={code}
                      onChange={(e) => {
                        setCode(e.target.value);
                        setError("");
                      }}
                      placeholder="Enter your local access code"
                      required
                      maxLength={128}
                      autoComplete="current-password"
                      aria-describedby="code-help"
                    />
                    <button
                      type="button"
                      aria-label={
                        show ? "Hide access code" : "Show access code"
                      }
                      onClick={() => setShow(!show)}
                    >
                      {show ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                  <small id="code-help">
                    On the host computer, find the code in{" "}
                    <code>.local/analyst-code</code>.
                  </small>
                </>
              ) : (
                <p className="reporter-note">
                  Start a guest session to submit emails and inspect your
                  assessments. An analyst code is required to approve notices.
                </p>
              )}
              {error && (
                <p role="alert" className="entry-error">
                  {error}
                </p>
              )}
              <button className="entry-submit" type="submit">
                {busy
                  ? "Opening workspace…"
                  : analyst
                    ? "Sign in as analyst"
                    : "Continue as reporter"}
                <ArrowRight size={17} />
              </button>
            </fieldset>
          </form>
          <div className="entry-foot">
            <i /> Local demo workspace
          </div>
        </section>
      </div>
    </main>
  );
}
