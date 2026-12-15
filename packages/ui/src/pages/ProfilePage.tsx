// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { startRegistration } from "@simplewebauthn/browser";
import { apiClient, normalizeRegistrationOptions } from "../api/client.js";
import { ErrorState, PageHeader } from "../components/Layout.js";
import { ValidationChecklist } from "../components/ValidationChecklist.js";
import { useToast } from "../components/ToastProvider.js";
import { useSession } from "../hooks/useSession.js";
import { getApiErrorMessage } from "../utils/apiErrorMessage.js";
import {
  firstPasswordValidationError,
  isPasswordValid,
  passwordValidationRules,
} from "../utils/authValidation.js";

export function ProfilePage() {
  const { session } = useSession();
  const toast = useToast();
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const passwordRules = passwordValidationRules(newPassword);
  const canSubmit = currentPassword.length > 0 && isPasswordValid(newPassword);

  const mutation = useMutation({
    mutationFn: () =>
      apiClient.changePassword(currentPassword || undefined, newPassword),
    onSuccess: () => {
      setCurrentPassword("");
      setNewPassword("");
      toast.success("Password updated.");
      setError(null);
    },
    onError: (err) => {
      setError(getApiErrorMessage(err, "Password change failed"));
    },
  });

  function onSubmit(event: FormEvent) {
    event.preventDefault();
    const passwordError = firstPasswordValidationError(newPassword);
    if (passwordError) {
      setError(passwordError);
      return;
    }
    setError(null);
    mutation.mutate();
  }

  return (
    <section>
      <PageHeader title="Profile & Security" subtitle="Password and account details." />
      <dl className="details">
        <div>
          <dt>Login</dt>
          <dd>{session?.login ?? "—"}</dd>
        </div>
        <div>
          <dt>Role</dt>
          <dd>{session?.role ?? "—"}</dd>
        </div>
      </dl>

      <h2>Change password</h2>
      <form onSubmit={onSubmit} className="stack">
        <label>
          Current password
          <input
            type="password"
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            autoComplete="current-password"
          />
        </label>
        <label>
          New password
          <input
            type="password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            required
            autoComplete="new-password"
          />
          <ValidationChecklist rules={passwordRules} visible={newPassword.length > 0} />
        </label>
        {error ? <ErrorState message={error} /> : null}
        <button type="submit" disabled={mutation.isPending || !canSubmit}>
          {mutation.isPending ? "Saving…" : "Change password"}
        </button>
      </form>

      <PasskeysSection />
    </section>
  );
}

function formatDate(value?: string | null): string {
  return value ? new Date(value).toLocaleString() : "Never";
}

function PasskeysSection() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);

  const credentials = useQuery({
    queryKey: ["webauthn-credentials"],
    queryFn: () => apiClient.listWebauthnCredentials(),
  });
  const refresh = () => queryClient.invalidateQueries({ queryKey: ["webauthn-credentials"] });

  const register = useMutation({
    mutationFn: async () => {
      const options = normalizeRegistrationOptions(await apiClient.webauthnRegisterOptions());
      const credential = await startRegistration({ optionsJSON: options });
      await apiClient.webauthnRegisterVerify(
        credential as unknown as Record<string, unknown>,
        name.trim() || undefined,
      );
    },
    onSuccess: () => {
      setName("");
      setError(null);
      toast.success("Passkey added.");
      void refresh();
    },
    onError: (err) => setError(getApiErrorMessage(err, "Passkey registration failed")),
  });

  const revoke = useMutation({
    mutationFn: (id: string) => apiClient.revokeWebauthnCredential(id),
    onSuccess: () => {
      setError(null);
      toast.success("Passkey removed.");
      void refresh();
    },
    onError: (err) => setError(getApiErrorMessage(err, "Passkey removal failed")),
  });

  const rows = credentials.data ?? [];
  const busy = register.isPending || revoke.isPending;

  function onAdd(event: FormEvent) {
    event.preventDefault();
    setError(null);
    register.mutate();
  }

  return (
    <>
      <h2>Passkeys (FIDO2 / WebAuthn)</h2>
      {credentials.isError ? (
        <ErrorState message={getApiErrorMessage(credentials.error, "Failed to load passkeys")} />
      ) : credentials.isLoading ? (
        <p className="muted">Loading…</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Added</th>
              <th>Last used</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((cred) => (
              <tr key={cred.id}>
                <td>{cred.name}</td>
                <td>{formatDate(cred.created_at)}</td>
                <td>{formatDate(cred.last_used_at)}</td>
                <td>
                  <button
                    type="button"
                    disabled={busy || rows.length <= 1}
                    title={rows.length <= 1 ? "You cannot remove your last passkey" : undefined}
                    onClick={() => {
                      if (window.confirm(`Remove passkey "${cred.name}"?`)) {
                        revoke.mutate(cred.id);
                      }
                    }}
                  >
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <form onSubmit={onAdd} className="stack">
        <label>
          New passkey label
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. YubiKey 5C"
            maxLength={128}
            disabled={busy}
          />
        </label>
        {error ? <ErrorState message={error} /> : null}
        <button type="submit" disabled={busy}>
          {register.isPending ? "Waiting for device…" : "Add passkey"}
        </button>
      </form>
    </>
  );
}
