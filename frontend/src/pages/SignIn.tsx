import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { ErrorNotice, Field } from "../components/ui";
import { post, type Session, setCsrf } from "../lib/api";

export function SignIn() {
  const client = useQueryClient();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const login = useMutation({
    mutationFn: () => post<Session>("/auth/login", { username, password }),
    onSuccess: (session) => {
      setCsrf(session.csrf_token);
      client.setQueryData(["session"], session);
    },
    onError: () => setPassword(""),
  });
  useEffect(() => {
    document.title = "Sign in · KavachSetu";
  }, []);
  return (
    <main className="login">
      <form
        onSubmit={(event) => {
          event.preventDefault();
          login.mutate();
        }}
      >
        <div className="stack-s">
          <div className="login-brand">
            <span className="brand-mark" aria-hidden="true">
              <svg width="20" height="20" viewBox="0 0 20 20">
                <path d="M3 3v14M17 3v14M3 10h14M6.5 10V6.5M10 10V5M13.5 10V6.5" fill="none" stroke="#ffffff" strokeWidth="2" strokeLinecap="round" />
              </svg>
            </span>
            <div>
              <h1>KavachSetu</h1>
              <p className="small muted">External attack surface &amp; defensive intelligence</p>
            </div>
          </div>
        </div>
        <Field label="Username">
          {(props) => <input {...props} autoComplete="username" required autoFocus value={username} onChange={(e) => setUsername(e.target.value)} />}
        </Field>
        <Field label="Password">
          {(props) => (
            <input {...props} type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
          )}
        </Field>
        {login.error && <ErrorNotice error={login.error} />}
        <button type="submit" className="btn btn-primary" disabled={login.isPending}>
          {login.isPending ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </main>
  );
}
